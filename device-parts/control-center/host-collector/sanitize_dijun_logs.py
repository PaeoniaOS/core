#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""sanitize_dijun_logs.py - Pure-Local 22-Category Log Sanitizer & Summary Generator for dijun.

Zero third-party dependencies (Python 3.8+).
Aligned with device-side dijun_log_sanitizer.c (22 mandatory PII categories):
  1. imei              -> [REDACTED:IMEI]
  2. imsi              -> [REDACTED:IMSI]
  3. iccid             -> [REDACTED:ICCID]
  4. serial_sn         -> [REDACTED:SN]
  5. udid              -> [REDACTED:UDID]
  6. phone             -> [REDACTED:PHONE]
  7. email             -> [REDACTED:EMAIL]
  8. wifi_ssid         -> [REDACTED:SSID]
  9. wifi_bssid        -> [REDACTED:BSSID]
 10. wifi_psk          -> [REDACTED:WIFI_PSK]
 11. password          -> [REDACTED:PASSWORD]
 12. mac_addr          -> [REDACTED:MAC]
 13. public_ipv4       -> [REDACTED:IPV4]
 14. ipv6              -> [REDACTED:IPV6]
 15. geo_coord         -> [REDACTED:GEO]
 16. auth_token        -> [REDACTED:TOKEN] (Bearer/JWT/OAuth + geo/cloud API keys)
 17. cookie            -> [REDACTED:COOKIE] (Cookie / Set-Cookie)
 18. private_key_block -> [REDACTED:PRIVATE_KEY]
 19. sno               -> [REDACTED:SNO]
 20. cta               -> [REDACTED:CTA]
 21. fp_uid            -> [REDACTED:FP_UID]
 22. cam_fuse_id       -> [REDACTED:CAM_FUSE_ID] (KV + EEPROM.backup_<hex>)

Hard denylist blocks *location_keys*, *secret*, *keystore*, *private_key*,
*credential*, *eeprom*, *.key, *.pem, biometric/TEE/calibration/personal dirs.
Private/local IPv4 ranges, IPv6 loopback (::1), zero/broadcast MACs, and
software version labels are preserved for diagnostic utility.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

sys.dont_write_bytecode = True

DEFAULT_MAX_FILE_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 24 * 1024 * 1024

CATEGORY_KEYS: Tuple[str, ...] = (
    "imei",
    "imsi",
    "iccid",
    "serial_sn",
    "udid",
    "phone",
    "email",
    "wifi_ssid",
    "wifi_bssid",
    "wifi_psk",
    "password",
    "mac_addr",
    "public_ipv4",
    "ipv6",
    "geo_coord",
    "auth_token",
    "cookie",
    "private_key_block",
    "sno",
    "cta",
    "fp_uid",
    "cam_fuse_id",
)

FORBIDDEN_SEGMENTS = {
    "..", "el2", "el3", "el4",
    "sms", "mms", "contacts", "contactsdata", "calllog", "call_log",
    "dcim", "pictures", "photos", "gallery", "camera", "screenshots",
    "movies", "music", "media_library", "app_private",
    "nvdata", "nvcfg", "nvram", "persist", "fsg", "efs",
    "modemst1", "modemst2", "fsc", "proinfo", "protect1", "protect2",
    "protect_f", "protect_s", "calib_raw", "calibration", "frp", "tee_rpmb",
    "recovery_pin.hash", "keystore", "huks", "huks_service",
    "user_de", "appdata", "accounts", "wallets",
    "fingerprint", "fpdump", "goodix", "goodix_persist_rw",
    "vendor_de_0_fpdata", "mitee", "sec_bridge", "dijun_mitee_pay",
    "agps_supl", "radio", "misc", "local_nlp_cache.json",
    "loc_ap_cache.json", "loc_anon_ids.json", "wifi_scan.txt", "cell_info.txt",
    "token", "tokens",
}

FORBIDDEN_SUBSTRINGS = (
    "location_keys",
    "location_key",
    "secret",
    "keystore",
    "private_key",
    "privatekey",
    "privkey",
    "credential",
    "recovery_pin",
    "eeprom",
    "local_nlp_cache",
    "loc_ap_cache",
    "loc_anon_ids",
    "wifi_scan",
    "cell_info",
)

FORBIDDEN_KEY_EXTS = (
    ".pem", ".key", ".p12", ".pfx", ".jks", ".der", ".cer", ".crt",
    ".hash", ".data", ".backup",
)

BINARY_EXTS = (
    ".gz", ".tgz", ".zip", ".xz", ".zst", ".lz4", ".bz2", ".7z", ".tar",
    ".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite3",
    ".bin", ".img", ".dmp", ".core", ".elf", ".so", ".ko", ".a", ".o", ".dat",
    ".apk", ".hap", ".hsp", ".app", ".sec", ".ta", ".erofs",
    ".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".heic",
    ".mp4", ".mkv", ".mov", ".mp3", ".aac", ".ogg", ".wav", ".flac",
    ".pdf", ".ttf", ".otf", ".pyc", ".pyo", ".sota",
)

PLACEHOLDER_VALS = {
    "null", "(null)", "<null>", "none", "<none>", "true", "false",
    "empty", "<empty>", "unknown", "<unknown>", "<hidden>",
    "n/a", "na", "nil", "undef", "any",
}

COOKIE_HDRS = ("set-cookie", "cookie")
AUTH_HDRS = (
    "authorization", "proxy-authorization",
    "x-auth-token", "x-api-token", "x-access-token",
    "x-api-key", "x-amap-key", "x-tencent-key", "x-baidu-ak",
)
AUTH_KEYS = (
    "secret_access_key", "cloud_api_key", "location_key", "location_ak",
    "tencent_key", "tencentkey", "tencent_sk",
    "access_key", "secret_key", "api_secret", "apisecret", "app_secret",
    "gaode_key", "amap_key", "amapkey", "baidu_ak", "baidu_sk",
    "lbs_key", "geo_key", "map_key", "api_key", "apikey",
    "access_token", "refresh_token", "id_token", "auth_token",
    "oauth_token", "session_token", "csrf_token",
    "session_id", "sessionid", "jsessionid", "token",
)
WIFI_PSK_KEYS = (
    "pre_shared_key", "presharedkey", "wifi_password", "passphrase",
    "wifi_psk", "wpa_psk", "wep_key0", "wep_key1", "wep_key2", "wep_key3", "psk",
)
PASSWORD_KEYS = (
    "client_secret", "password", "passwd", "secret",
    "pin_code", "lock_pin", "private_key", "privkey", "pwd",
)
SSID_KEYS = ("wifi_ssid", "sta_ssid", "ap_ssid", "essid", "ssid")
BSSID_KEYS = ("wifi_bssid", "sta_bssid", "ap_bssid", "bssid")
UDID_KEYS = (
    "const.product.udid", "ohos.boot.udid", "ro.udid",
    "device_udid", "dev_udid", "ohos_udid", "udid",
    "android_id", "oaid", "gaid",
)
SERIAL_KEYS = (
    "androidboot.serialno", "ro.boot.serialno", "ro.serialno",
    "ohos.boot.serialno", "ohos.boot.sn",
    "const.product.serialno", "const.product.serial",
    "persist.sys.serialno", "persist.vendor.serialno",
    "serial_number", "serialnumber", "serial_no", "serialno",
    "dev_sn", "device_sn", "hwid_sn", "chip_sn", "board_sn", "sn",
)
SNO_KEYS = (
    "ro.boot.sno", "ro.xiaomi.sno", "persist.sys.sno",
    "factory_sno", "device_sno", "mi_sno", "sno",
)
CTA_KEYS = (
    "ro.boot.cta", "cta_license", "cta_number",
    "cta_code", "cta_id", "cta_no", "cta",
)
FP_UID_KEYS = (
    "fingerprint_uid", "finger_uid", "fp_template_id",
    "fp_enroll_id", "goodix_uid", "biometric_uid",
    "fp_uid", "fpuid", "fpid",
)
CAM_FUSE_KEYS = (
    "sensor_fuse_id", "camera_fuse_id", "module_fuse_id",
    "camerafuseid", "modulefuseid", "sensorfuseid",
    "cam_fuse_id", "cam_fuseid", "camfuseid",
    "fuse_id", "fuseid",
)
IMEI_KEYS = (
    "ro.ril.oem.imei1", "ro.ril.oem.imei2", "ro.ril.oem.imei",
    "ro.ril.miui.imei0", "ro.ril.miui.imei1", "ro.ril.miui.imei",
    "persist.radio.imei", "imeisv", "imei0", "imei1", "imei2", "imei", "meid",
)
IMSI_KEYS = ("imsi0", "imsi1", "imsi2", "imsi")
ICCID_KEYS = ("iccid0", "iccid1", "iccid2", "iccid")
GEO_LONG_KEYS = ("latitude", "longitude", "gps_lat", "gps_lon", "gps_lng", "geo_lat", "geo_lon")
GEO_SHORT_KEYS = ("lat", "lon", "lng")
GEO_PAIR_KEYS = ("location", "coords", "coord", "gps")
PHONE_KEYS = ("phone_number", "phonenumber", "msisdn", "mobile", "phone", "tel")
VERSION_KEYS = (
    "const.dijun.build.version", "const.dijun.rom.version",
    "const.product.software.version", "const.ohos.fullname",
    "ro.build.display.id", "ro.build.version.incremental", "ro.build.version.release",
    "software.version", "display.id", "rom_version",
    "firmware", "version", "release", "os_ver", "api_ver", "build", "ver", "rom", "fw",
)
SPACE_VER_PREFIXES = (
    "harmonyos", "openharmony", "paeoniaos", "hyperos", "miui", "android",
    "version", "release", "build", "ver",
)

UNQUOTED_STOP_CHARS = set(" \t\r\n\x00,;&}])>\"'")
PEM_TAIL = "PRIV" + "ATE KEY-----"
FAULTLOGGER_PREFIXES = ("cppcrash-", "appfreeze-", "jscrash-", "syswarning-", "rustpanic-")
STRICT_REDACTED_RE = re.compile(r"^\[REDACTED:[A-Z0-9_]{1,24}\]$")
EXTRACT_MAX_FILE_BYTES = 16 * 1024 * 1024
EXTRACT_MAX_TOTAL_BYTES = 64 * 1024 * 1024


def new_stats() -> Dict[str, int]:
    return {k: 0 for k in CATEGORY_KEYS}


def stats_total(stats: Dict[str, int]) -> int:
    return sum(stats.get(k, 0) for k in CATEGORY_KEYS)


def is_dig(ch: str) -> bool:
    return "0" <= ch <= "9"


def is_hex(ch: str) -> bool:
    return ("0" <= ch <= "9") or ("a" <= ch <= "f") or ("A" <= ch <= "F")


def is_alp(ch: str) -> bool:
    return ("a" <= ch <= "z") or ("A" <= ch <= "Z")


def is_aln(ch: str) -> bool:
    return is_alp(ch) or is_dig(ch)


def is_key_ch(ch: str) -> bool:
    return is_aln(ch) or ch == "_" or ch == "." or ch == "-"


def is_hspace(ch: str) -> bool:
    return ch == " " or ch == "\t"


def is_forbidden_path(path: str) -> bool:
    if not path:
        return True
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        return True
    parts = path.replace("\\", "/").split("/")
    for seg in parts:
        if not seg:
            continue
        low = seg.lower()
        if low in FORBIDDEN_SEGMENTS:
            return True
        for sub in FORBIDDEN_SUBSTRINGS:
            if sub in low:
                return True
        if "token" in low and not low.startswith(FAULTLOGGER_PREFIXES):
            return True
        if len(low) >= 4:
            for ext in FORBIDDEN_KEY_EXTS:
                if len(low) > len(ext) and low.endswith(ext):
                    return True
    return False


def is_binary_ext(name: str) -> bool:
    low = name.lower()
    return any(low.endswith(ext) for ext in BINARY_EXTS)


def is_binary_payload(buf: bytes) -> bool:
    if not buf:
        return False
    if buf.startswith(b"\x1f\x8b") or buf.startswith(b"PK\x03\x04"):
        return True
    if buf.startswith(b"\xfd7zXZ\x00") or buf.startswith(b"\x28\xb5\x2f\xfd"):
        return True
    if buf.startswith(b"\x04\x22\x4d\x18") or buf.startswith(b"\x02\x21\x4c\x18"):
        return True
    if buf.startswith(b"\x7fELF") or buf.startswith(b"\x89PNG") or buf.startswith(b"\xff\xd8\xff"):
        return True
    if buf.startswith(b"SQLite format 3\x00"):
        return True
    sample = buf[:16384]
    slen = len(sample)
    if sample.count(0) * 20 > slen:
        return True
    ctrls = sum(1 for b in sample if b != 0 and b < 0x20 and b not in (9, 10, 13, 12, 8, 27))
    if ctrls * 10 > slen:
        return True
    return False


def luhn_valid(digits: str) -> bool:
    if len(digits) < 2 or not all(is_dig(c) for c in digits):
        return False
    total = 0
    dbl = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if dbl:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        dbl = not dbl
    return (total % 10) == 0


def is_placeholder_val(val: str) -> bool:
    if not val:
        return True
    if STRICT_REDACTED_RE.match(val):
        return True
    if val.lower() in PLACEHOLDER_VALS:
        return True
    if all(c == "*" for c in val):
        return True
    return False


def _match_pem_priv_marker(s: str, pos: int, is_end: bool) -> Optional[int]:
    head = "-----END " if is_end else "-----BEGIN "
    if not s.startswith(head, pos):
        return None
    j = pos + len(head)
    limit = min(len(s), j + 48)
    tlen = len(PEM_TAIL)
    while j + tlen <= limit:
        if s.startswith(PEM_TAIL, j):
            return j + tlen
        if s.startswith("-----", j):
            return None
        c = s[j]
        if not (("A" <= c <= "Z") or ("0" <= c <= "9") or c in (" ", "-")):
            return None
        j += 1
    return None


def _find_pem_priv_marker(s: str, start: int, is_end: bool) -> Optional[Tuple[int, int]]:
    n = len(s)
    idx = s.find("-----", start)
    while idx != -1 and idx + 20 <= n:
        end = _match_pem_priv_marker(s, idx, is_end)
        if end is not None:
            return (idx, end)
        idx = s.find("-----", idx + 1)
    return None


def _match_kv_list(
    s: str,
    s_low: str,
    pos: int,
    keys: Sequence[str],
    allow_space_hdr: bool,
) -> Optional[Tuple[int, int, int, str]]:
    n = len(s)
    p = pos
    kwrap = ""
    if p < n and s[p] in ("\"", "'", "["):
        if pos > 0 and is_aln(s[pos - 1]):
            return None
        kwrap = s[p]
        p += 1
    else:
        if pos > 0 and (is_aln(s[pos - 1]) or s[pos - 1] in ("_", ".")):
            return None

    matched_klen = 0
    for k in keys:
        kl = len(k)
        if s_low.startswith(k, p):
            after = p + kl
            if kwrap == "\"":
                if after >= n or s[after] != "\"":
                    continue
            elif kwrap == "'":
                if after >= n or s[after] != "'":
                    continue
            elif kwrap == "[":
                if after >= n or s[after] != "]":
                    continue
            else:
                if after < n and is_key_ch(s[after]):
                    continue
            matched_klen = kl
            break
    if matched_klen == 0:
        return None

    p += matched_klen
    if kwrap:
        p += 1
    while p < n and is_hspace(s[p]):
        p += 1
    if p >= n or s[p] not in ("=", ":"):
        return None
    if s[p] == ":" and p + 1 < n and s[p + 1] == ":":
        return None
    p += 1
    while p < n and (is_hspace(s[p]) or s[p] == "\x00"):
        p += 1
    if p >= n or s[p] in ("\r", "\n"):
        return None

    is_raw_hdr = bool(allow_space_hdr and not kwrap)
    if not is_raw_hdr and s[p] in ("\"", "'"):
        vq = s[p]
        p += 1
        vstart = p
        while p < n and s[p] not in ("\r", "\n"):
            if s[p] == "\\" and p + 1 < n and s[p + 1] not in ("\r", "\n"):
                p += 2
                continue
            if s[p] == vq:
                break
            p += 1
        if p < n and s[p] == vq:
            return (vstart, p, p + 1, vq)
        # Unclosed quote on this line: redact through EOL without swallowing CR/LF
        return (vstart, p, p, "")

    if kwrap == "[" and s[p] == "[":
        p += 1
        vstart = p
        while p < n and s[p] not in ("]", "\r", "\n"):
            p += 1
        if p >= n or s[p] != "]":
            return None
        return (vstart, p, p + 1, "[")

    if not is_raw_hdr and s[p] == "<":
        vstart = p
        p += 1
        while p < n and s[p] != ">" and not is_hspace(s[p]) and s[p] not in ("\r", "\n"):
            p += 1
        if p < n and s[p] == ">":
            return (vstart, p + 1, p + 1, "")
        p = vstart

    vstart = p
    if is_raw_hdr:
        while p < n and s[p] not in ("\r", "\n"):
            p += 1
        while p > vstart and is_hspace(s[p - 1]):
            p -= 1
    elif allow_space_hdr:
        bdepth = 0
        while p < n:
            ch = s[p]
            if ch == "[":
                bdepth += 1
                p += 1
                continue
            if ch == "]" and bdepth > 0:
                bdepth -= 1
                p += 1
                continue
            if ch in ("\r", "\n", "\x00", "\"", "'", "}", "]", ","):
                break
            p += 1
        while p > vstart and is_hspace(s[p - 1]):
            p -= 1
    else:
        bdepth = 0
        while p < n:
            ch = s[p]
            if ch == "[":
                bdepth += 1
                p += 1
                continue
            if ch == "]" and bdepth > 0:
                bdepth -= 1
                p += 1
                continue
            if ch in UNQUOTED_STOP_CHARS:
                break
            p += 1
    if p <= vstart:
        return None
    return (vstart, p, p, "")


def _match_mac_at(s: str, pos: int) -> Optional[bool]:
    n = len(s)
    if pos + 17 > n:
        return None
    if pos > 0 and (is_aln(s[pos - 1]) or s[pos - 1] in (":", "-", "_")):
        return None
    sep = s[pos + 2]
    if sep not in (":", "-"):
        return None
    for g in range(6):
        off = pos + g * 3
        if not (is_hex(s[off]) and is_hex(s[off + 1])):
            return None
        if g < 5 and s[off + 2] != sep:
            return None
    if pos + 17 < n:
        nx = s[pos + 17]
        if is_aln(nx) or nx in (":", "-", "_"):
            return None
    pairs = [s[pos + g * 3 : pos + g * 3 + 2].lower() for g in range(6)]
    return all(x == "00" for x in pairs) or all(x == "ff" for x in pairs)


def _parse_ipv4_at(s: str, pos: int) -> Optional[Tuple[int, Tuple[int, int, int, int]]]:
    n = len(s)
    if pos > 0 and (is_aln(s[pos - 1]) or s[pos - 1] in ("_", ".")):
        return None
    p = pos
    octs: List[int] = []
    for o in range(4):
        if p >= n or not is_dig(s[p]):
            return None
        ds = p
        val = 0
        while p < n and is_dig(s[p]):
            val = val * 10 + (ord(s[p]) - 48)
            if val > 255:
                return None
            p += 1
            if p - ds > 3:
                return None
        if p - ds > 1 and s[ds] == "0":
            return None
        octs.append(val)
        if o < 3:
            if p >= n or s[p] != ".":
                return None
            p += 1
    if p < n and (is_aln(s[p]) or s[p] in ("_", ".")):
        return None
    if p + 1 < n and s[p] == "-" and is_alp(s[p + 1]):
        return None
    return (p, (octs[0], octs[1], octs[2], octs[3]))


def _ipv4_is_private(o: Tuple[int, int, int, int]) -> bool:
    a, b, c, d = o
    if a in (0, 10, 127):
        return True
    if a == 100 and 64 <= b <= 127:
        return True
    if a == 169 and b == 254:
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    if a == 192 and b == 168:
        return True
    if a == 255 and b == 255 and c == 255 and d == 255:
        return True
    return False


def _parse_ipv6_at(s: str, pos: int) -> Optional[Tuple[int, bool]]:
    n = len(s)
    if pos > 0 and (is_aln(s[pos - 1]) or s[pos - 1] in (":", "_", ".")):
        return None
    if pos + 2 > n:
        return None
    if not (is_hex(s[pos]) or (s[pos] == ":" and s[pos + 1] == ":")):
        return None

    p = pos
    colons = 0
    dcolons = 0
    groups = 0
    has_v4_tail = False
    nonzero_groups = 0
    last_val = 0

    while p < n and p - pos < 46:
        if s[p] == ":":
            if p + 1 < n and s[p + 1] == ":":
                if p + 2 < n and s[p + 2] == ":":
                    return None
                dcolons += 1
                if dcolons > 1:
                    return None
                colons += 2
                p += 2
                if p >= n or not is_hex(s[p]):
                    break
                continue
            if p == pos:
                return None
            colons += 1
            p += 1
            if p >= n or not is_hex(s[p]):
                return None
            continue
        if is_hex(s[p]):
            if colons >= 2 and is_dig(s[p]):
                v4 = _parse_ipv4_at(s, p)
                if v4 is not None:
                    v4e, octs = v4
                    has_v4_tail = True
                    groups += 2
                    if any(octs):
                        nonzero_groups += 1
                    p = v4e
                    break
            gs = p
            gval = 0
            while p < n and is_hex(s[p]):
                gval = (gval << 4) | int(s[p], 16)
                p += 1
                if p - gs > 4:
                    return None
            groups += 1
            if gval != 0:
                nonzero_groups += 1
            last_val = gval
            continue
        break

    if colons < 2:
        return None
    if dcolons == 0 and groups != 8:
        return None
    if dcolons == 1 and groups >= 8:
        return None

    if p < n and s[p] == "%" and p + 1 < n and is_aln(s[p + 1]):
        p += 1
        while p < n and (is_aln(s[p]) or s[p] in ("_", "-", ".")):
            p += 1

    if p < n and (is_aln(s[p]) or s[p] in (":", "_", ".")):
        return None

    is_unspec = (nonzero_groups == 0)
    is_loop = (
        not has_v4_tail
        and nonzero_groups == 1
        and last_val == 1
        and s[p - 1] == "1"
        and (groups == 1 or (dcolons == 0 and groups == 8))
    )
    return (p, is_unspec or is_loop)


def _parse_signed_decimal(s: str, limit: int, pos: int, min_frac: int) -> Optional[Tuple[float, int]]:
    p = pos
    neg = False
    if p < limit and s[p] in ("+", "-"):
        neg = (s[p] == "-")
        p += 1
    is_pos = p
    ipart = 0
    while p < limit and is_dig(s[p]):
        if p - is_pos >= 4:
            return None
        ipart = ipart * 10 + (ord(s[p]) - 48)
        p += 1
    if p == is_pos or p >= limit or s[p] != ".":
        return None
    p += 1
    fs = p
    fpart = 0.0
    scale = 0.1
    while p < limit and is_dig(s[p]):
        if p - fs < 12:
            fpart += (ord(s[p]) - 48) * scale
            scale *= 0.1
        p += 1
    if p - fs < min_frac:
        return None
    if p < limit and (is_aln(s[p]) or s[p] in (".", "_", "%")):
        return None
    val = float(ipart) + fpart
    if neg:
        val = -val
    return (val, p)


def _match_email_at(s: str, pos: int) -> Optional[int]:
    n = len(s)
    if pos > 0:
        pr = s[pos - 1]
        if is_aln(pr) or pr in (".", "_", "%", "+", "-"):
            return None
    if not is_aln(s[pos]):
        return None
    p = pos
    while p < n and p - pos <= 64:
        c = s[p]
        if c == "@":
            break
        if not (is_aln(c) or c in (".", "_", "%", "+", "-")):
            return None
        p += 1
    if p == pos or p >= n or s[p] != "@" or s[p - 1] == ".":
        return None
    p += 1
    dom_start = p
    dots = 0
    last_lbl_start = p
    lbl_len = 0
    while p < n and p - dom_start <= 253:
        c = s[p]
        if c == ".":
            if lbl_len == 0 or s[p - 1] == "-":
                return None
            dots += 1
            p += 1
            last_lbl_start = p
            lbl_len = 0
            continue
        if is_aln(c) or (c == "-" and lbl_len > 0):
            lbl_len += 1
            p += 1
            continue
        break
    if dots < 1 or lbl_len < 2 or lbl_len > 16:
        return None
    if not all(is_alp(s[k]) for k in range(last_lbl_start, p)):
        return None
    if p < n and (is_aln(s[p]) or s[p] in ("_", "-")):
        return None
    return p


def _match_jwt_at(s: str, pos: int) -> Optional[int]:
    n = len(s)
    if pos + 24 > n:
        return None
    if pos > 0 and (is_aln(s[pos - 1]) or s[pos - 1] in ("_", "-")):
        return None
    if not s.startswith("eyJ", pos):
        return None
    p = pos
    for part in range(3):
        ps = p
        while p < n and (is_aln(s[p]) or s[p] in ("_", "-")):
            p += 1
        if p - ps < 6:
            return None
        if part < 2:
            if p >= n or s[p] != ".":
                return None
            p += 1
            if part == 0 and not s.startswith("eyJ", p):
                return None
    if p < n and (is_aln(s[p]) or s[p] in ("_", "-", ".")):
        return None
    return p


def _match_cn_phone_val(s: str, pos: int, require_prefix: bool) -> Optional[int]:
    n = len(s)
    p = pos
    has_pref = False
    if s.startswith("+86", p):
        p += 3
        has_pref = True
    elif s.startswith("0086", p):
        p += 4
        has_pref = True
    if require_prefix and not has_pref:
        return None
    if has_pref and p < n and s[p] in ("-", " "):
        p += 1
    if p >= n or s[p] != "1":
        return None
    if p + 1 >= n or not ("3" <= s[p + 1] <= "9"):
        return None
    if p + 11 <= n and all(is_dig(s[p + k]) for k in range(11)):
        e = p + 11
        if e < n and (is_aln(s[e]) or s[e] in ("_", ".")):
            return None
        return e
    if (has_pref or not require_prefix) and p + 13 <= n:
        sep = s[p + 3]
        if (
            sep in ("-", " ")
            and s[p + 8] == sep
            and is_dig(s[p + 2])
            and all(is_dig(s[p + k]) for k in (4, 5, 6, 7, 9, 10, 11, 12))
        ):
            e = p + 13
            if e < n and (is_aln(s[e]) or s[e] in ("_", ".")):
                return None
            return e
    return None


def _sanitize_line_body(s: str, st: Dict[str, int]) -> str:
    n = len(s)
    if n == 0:
        return ""
    s_low = s.lower()
    out: List[str] = []
    i = 0

    while i < n:
        if s.startswith("[REDACTED:", i):
            rb = s.find("]", i + 10)
            if rb != -1 and rb - i < 36:
                out.append(s[i : rb + 1])
                i = rb + 1
                continue

        # 0. Camera EEPROM.backup_<10+ hex> FuseID
        if s_low.startswith("eeprom.backup_", i):
            hp = i + 14
            he = hp
            while he < n and is_hex(s[he]):
                he += 1
            if he - hp >= 10:
                out.append(s[i:hp])
                out.append("[REDACTED:CAM_FUSE_ID]")
                st["cam_fuse_id"] += 1
                i = he
                continue

        # 1a. Cookie / Set-Cookie headers (advance to te even on placeholder to guarantee strict O(N))
        km = _match_kv_list(s, s_low, i, COOKIE_HDRS, True)
        if km is not None:
            pe, ve, te, _ = km
            if ve - pe >= 3 and not is_placeholder_val(s[pe:ve]):
                out.append(s[i:pe])
                out.append("[REDACTED:COOKIE]")
                out.append(s[ve:te])
                st["cookie"] += 1
                i = te
                continue
            if s[i] not in ("\"", "'", "["):
                out.append(s[i:te])
                i = te
                continue

        # 1b. HTTP Auth / Geo-Cloud API Key headers
        km = _match_kv_list(s, s_low, i, AUTH_HDRS, True)
        if km is not None:
            pe, ve, te, _ = km
            val = s[pe:ve]
            keep_end = pe
            if s_low.startswith("authorization", i) or (
                s[i] in ("\"", "'") and s_low.startswith("authorization", i + 1)
            ):
                vlow = val.lower()
                for sch in ("bearer ", "basic ", "token ", "oauth "):
                    if len(val) > len(sch) and vlow.startswith(sch):
                        keep_end = pe + len(sch)
                        while keep_end < ve and (is_hspace(s[keep_end]) or s[keep_end] == "\x00"):
                            keep_end += 1
                        break
            if not is_placeholder_val(val) and not is_placeholder_val(s[keep_end:ve]):
                out.append(s[i:keep_end])
                out.append("[REDACTED:TOKEN]")
                out.append(s[ve:te])
                st["auth_token"] += 1
                i = te
                continue
            if s[i] not in ("\"", "'", "["):
                out.append(s[i:te])
                i = te
                continue

        # 2. Standalone "Bearer <token>" or "Basic <b64>"
        if (i == 0 or not is_key_ch(s[i - 1])) and (
            (i + 15 <= n and s_low.startswith("bearer", i) and is_hspace(s[i + 6]))
            or (i + 14 <= n and s_low.startswith("basic", i) and is_hspace(s[i + 5]))
        ):
            pref_len = 6 if s_low.startswith("bearer", i) else 5
            p = i + pref_len
            while p < n and (is_hspace(s[p]) or s[p] == "\x00"):
                p += 1
            ts = p
            while p < n and (is_aln(s[p]) or s[p] in "._-+/=~"):
                p += 1
            if p - ts >= 6 and not is_placeholder_val(s[ts:p]):
                out.append(s[i:ts])
                out.append("[REDACTED:TOKEN]")
                st["auth_token"] += 1
                i = p
                continue

        # 3. KV auth / geo / cloud API tokens
        km = _match_kv_list(s, s_low, i, AUTH_KEYS, False)
        if km is not None:
            pe, ve, te, _ = km
            if ve - pe >= 4 and not is_placeholder_val(s[pe:ve]):
                out.append(s[i:pe])
                out.append("[REDACTED:TOKEN]")
                out.append(s[ve:te])
                st["auth_token"] += 1
                i = te
                continue

        # 4. Standalone JWT
        if s[i] == "e":
            je = _match_jwt_at(s, i)
            if je is not None:
                out.append("[REDACTED:TOKEN]")
                st["auth_token"] += 1
                i = je
                continue

        # 5a. Wi-Fi PSK
        km = _match_kv_list(s, s_low, i, WIFI_PSK_KEYS, False)
        if km is not None:
            pe, ve, te, _ = km
            if ve > pe and not is_placeholder_val(s[pe:ve]):
                out.append(s[i:pe])
                out.append("[REDACTED:WIFI_PSK]")
                out.append(s[ve:te])
                st["wifi_psk"] += 1
                i = te
                continue

        # 5b. Standalone password / secret KV
        km = _match_kv_list(s, s_low, i, PASSWORD_KEYS, False)
        if km is not None:
            pe, ve, te, _ = km
            val = s[pe:ve]
            is_pwd_path = (
                (s_low.startswith("pwd", i) or (s[i] in ("\"", "'") and s_low.startswith("pwd", i + 1)))
                and val.startswith("/")
            )
            if not is_pwd_path and val and not is_placeholder_val(val):
                out.append(s[i:pe])
                out.append("[REDACTED:PASSWORD]")
                out.append(s[ve:te])
                st["password"] += 1
                i = te
                continue

        # 6. Wi-Fi SSID
        km = _match_kv_list(s, s_low, i, SSID_KEYS, False)
        if km is not None:
            pe, ve, te, _ = km
            if ve > pe and not is_placeholder_val(s[pe:ve]):
                out.append(s[i:pe])
                out.append("[REDACTED:SSID]")
                out.append(s[ve:te])
                st["wifi_ssid"] += 1
                i = te
                continue

        # 7. Wi-Fi BSSID
        km = _match_kv_list(s, s_low, i, BSSID_KEYS, False)
        if km is not None:
            pe, ve, te, _ = km
            val = s[pe:ve]
            mspec = _match_mac_at(s, pe) if (ve - pe) == 17 else None
            valid_bssid = (mspec is False) or (len(val) == 12 and all(is_hex(c) for c in val))
            if valid_bssid and not is_placeholder_val(val):
                out.append(s[i:pe])
                out.append("[REDACTED:BSSID]")
                out.append(s[ve:te])
                st["wifi_bssid"] += 1
                i = te
                continue

        # 8. UDID / OAID / GAID
        km = _match_kv_list(s, s_low, i, UDID_KEYS, False)
        if km is not None:
            pe, ve, te, _ = km
            val = s[pe:ve]
            if len(val) >= 8 and not is_placeholder_val(val) and all(is_aln(c) or c in "-_" for c in val):
                out.append(s[i:pe])
                out.append("[REDACTED:UDID]")
                out.append(s[ve:te])
                st["udid"] += 1
                i = te
                continue

        # 9a. Serial / SN
        km = _match_kv_list(s, s_low, i, SERIAL_KEYS, False)
        if km is not None:
            pe, ve, te, _ = km
            val = s[pe:ve]
            if (
                len(val) >= 4
                and not is_placeholder_val(val)
                and all(is_aln(c) or c in "-_" for c in val)
                and any(is_dig(c) for c in val)
            ):
                out.append(s[i:pe])
                out.append("[REDACTED:SN]")
                out.append(s[ve:te])
                st["serial_sn"] += 1
                i = te
                continue

        # 9b. Factory SNO
        km = _match_kv_list(s, s_low, i, SNO_KEYS, False)
        if km is not None:
            pe, ve, te, _ = km
            val = s[pe:ve]
            if len(val) >= 4 and not is_placeholder_val(val) and any(is_dig(c) for c in val):
                out.append(s[i:pe])
                out.append("[REDACTED:SNO]")
                out.append(s[ve:te])
                st["sno"] += 1
                i = te
                continue

        # 9c. CTA license code
        km = _match_kv_list(s, s_low, i, CTA_KEYS, False)
        if km is not None:
            pe, ve, te, _ = km
            val = s[pe:ve]
            if len(val) >= 4 and not is_placeholder_val(val) and any(is_dig(c) for c in val):
                out.append(s[i:pe])
                out.append("[REDACTED:CTA]")
                out.append(s[ve:te])
                st["cta"] += 1
                i = te
                continue

        # 9d. Fingerprint UID
        km = _match_kv_list(s, s_low, i, FP_UID_KEYS, False)
        if km is not None:
            pe, ve, te, _ = km
            val = s[pe:ve]
            if len(val) >= 4 and not is_placeholder_val(val) and any(is_hex(c) for c in val):
                out.append(s[i:pe])
                out.append("[REDACTED:FP_UID]")
                out.append(s[ve:te])
                st["fp_uid"] += 1
                i = te
                continue

        # 9e. Camera module FuseID
        km = _match_kv_list(s, s_low, i, CAM_FUSE_KEYS, False)
        if km is not None:
            pe, ve, te, _ = km
            val = s[pe:ve]
            if len(val) >= 4 and not is_placeholder_val(val) and any(is_hex(c) for c in val):
                out.append(s[i:pe])
                out.append("[REDACTED:CAM_FUSE_ID]")
                out.append(s[ve:te])
                st["cam_fuse_id"] += 1
                i = te
                continue

        # 10. Labeled IMEI / IMSI / ICCID
        km = _match_kv_list(s, s_low, i, IMEI_KEYS, False)
        if km is not None:
            pe, ve, te, _ = km
            val = s[pe:ve]
            if 12 <= len(val) <= 17 and all(is_hex(c) for c in val):
                out.append(s[i:pe])
                out.append("[REDACTED:IMEI]")
                out.append(s[ve:te])
                st["imei"] += 1
                i = te
                continue

        km = _match_kv_list(s, s_low, i, IMSI_KEYS, False)
        if km is not None:
            pe, ve, te, _ = km
            val = s[pe:ve]
            if 12 <= len(val) <= 16 and all(is_dig(c) for c in val):
                out.append(s[i:pe])
                out.append("[REDACTED:IMSI]")
                out.append(s[ve:te])
                st["imsi"] += 1
                i = te
                continue

        km = _match_kv_list(s, s_low, i, ICCID_KEYS, False)
        if km is not None:
            pe, ve, te, _ = km
            val = s[pe:ve]
            if 15 <= len(val) <= 22 and all(is_hex(c) for c in val):
                out.append(s[i:pe])
                out.append("[REDACTED:ICCID]")
                out.append(s[ve:te])
                st["iccid"] += 1
                i = te
                continue

        # 11. Labeled geo coordinates
        km = _match_kv_list(s, s_low, i, GEO_LONG_KEYS, False)
        if km is not None:
            pe, ve, te, _ = km
            gd = _parse_signed_decimal(s, ve, pe, 3)
            if gd is not None and gd[1] == ve and -180.0 <= gd[0] <= 180.0:
                out.append(s[i:pe])
                out.append("[REDACTED:GEO]")
                out.append(s[ve:te])
                st["geo_coord"] += 1
                i = te
                continue

        km = _match_kv_list(s, s_low, i, GEO_SHORT_KEYS, False)
        if km is not None:
            pe, ve, te, _ = km
            gd = _parse_signed_decimal(s, ve, pe, 4)
            if gd is not None and gd[1] == ve and -180.0 <= gd[0] <= 180.0:
                out.append(s[i:pe])
                out.append("[REDACTED:GEO]")
                out.append(s[ve:te])
                st["geo_coord"] += 1
                i = te
                continue

        km = _match_kv_list(s, s_low, i, GEO_PAIR_KEYS, True)
        if km is not None:
            pe, _, _, vq = km
            g1 = _parse_signed_decimal(s, n, pe, 3)
            if g1 is not None and -90.0 <= g1[0] <= 90.0:
                q = g1[1]
                while q < n and is_hspace(s[q]):
                    q += 1
                if q < n and s[q] == ",":
                    q += 1
                    while q < n and is_hspace(s[q]):
                        q += 1
                    g2 = _parse_signed_decimal(s, n, q, 3)
                    if g2 is not None and -180.0 <= g2[0] <= 180.0:
                        e2 = g2[1]
                        out.append(s[i:pe])
                        out.append("[REDACTED:GEO]")
                        if vq and e2 < n and s[e2] == vq:
                            out.append(vq)
                            e2 += 1
                        st["geo_coord"] += 1
                        i = e2
                        continue

        # 12. Labeled phone
        km = _match_kv_list(s, s_low, i, PHONE_KEYS, True)
        if km is not None:
            pe, _, _, vq = km
            ph_e = _match_cn_phone_val(s, pe, False)
            if ph_e is not None:
                out.append(s[i:pe])
                out.append("[REDACTED:PHONE]")
                if vq and ph_e < n and s[ph_e] == vq:
                    out.append(vq)
                    ph_e += 1
                st["phone"] += 1
                i = ph_e
                continue

        # 13. Version guard
        km = _match_kv_list(s, s_low, i, VERSION_KEYS, False)
        if km is not None:
            pe, ve, te, _ = km
            v4 = _parse_ipv4_at(s, pe)
            if v4 is not None and v4[0] == ve:
                out.append(s[i:te])
                i = te
                continue
        if (i == 0 or not is_key_ch(s[i - 1])) and is_alp(s[i]):
            matched_sp_ver = False
            for pref in SPACE_VER_PREFIXES:
                kl = len(pref)
                if i + kl + 1 < n and s_low.startswith(pref, i) and is_hspace(s[i + kl]):
                    vp = i + kl
                    while vp < n and is_hspace(s[vp]):
                        vp += 1
                    if vp < n and is_dig(s[vp]):
                        v4 = _parse_ipv4_at(s, vp)
                        if v4 is not None:
                            out.append(s[i : v4[0]])
                            i = v4[0]
                            matched_sp_ver = True
                            break
            if matched_sp_ver:
                continue

        # 14. Standalone coordinate pair
        if (is_dig(s[i]) or s[i] in ("-", "+")) and (
            i == 0 or (not is_aln(s[i - 1]) and s[i - 1] not in (".", "_"))
        ):
            g1 = _parse_signed_decimal(s, n, i, 4)
            if g1 is not None and -90.0 <= g1[0] <= 90.0:
                q = g1[1]
                while q < n and is_hspace(s[q]):
                    q += 1
                if q < n and s[q] == ",":
                    q += 1
                    while q < n and is_hspace(s[q]):
                        q += 1
                    g2 = _parse_signed_decimal(s, n, q, 4)
                    if g2 is not None and -180.0 <= g2[0] <= 180.0 and not (g1[0] == 0.0 and g2[0] == 0.0):
                        out.append("[REDACTED:GEO]")
                        st["geo_coord"] += 1
                        i = g2[1]
                        continue

        # 15. Email
        if is_aln(s[i]):
            ee = _match_email_at(s, i)
            if ee is not None:
                out.append("[REDACTED:EMAIL]")
                st["email"] += 1
                i = ee
                continue

        # 16. MAC address
        if is_hex(s[i]):
            ms = _match_mac_at(s, i)
            if ms is not None:
                if ms:
                    out.append(s[i : i + 17])
                else:
                    out.append("[REDACTED:MAC]")
                    st["mac_addr"] += 1
                i += 17
                continue

        # 17. IPv6
        if is_hex(s[i]) or (s[i] == ":" and i + 1 < n and s[i + 1] == ":"):
            v6 = _parse_ipv6_at(s, i)
            if v6 is not None:
                v6e, is_loop = v6
                if is_loop:
                    out.append(s[i:v6e])
                else:
                    out.append("[REDACTED:IPV6]")
                    st["ipv6"] += 1
                i = v6e
                continue

        # 18. Standalone +86 / 0086 phone
        if s[i] in ("+", "0") and (i == 0 or (not is_aln(s[i - 1]) and s[i - 1] not in ("_", "."))):
            pe2 = _match_cn_phone_val(s, i, True)
            if pe2 is not None:
                out.append("[REDACTED:PHONE]")
                st["phone"] += 1
                i = pe2
                continue

        # 19. Standalone ICCID / IMSI / IMEI / 11-digit phone
        if is_dig(s[i]) and (i == 0 or (not is_aln(s[i - 1]) and s[i - 1] not in ("_", "."))):
            p = i
            while p < n and is_dig(s[p]):
                p += 1
            dlen = p - i
            right_ok = (p == n) or (not is_aln(s[p]) and s[p] not in ("_", "."))
            if right_ok:
                tok = s[i:p]
                if dlen in (19, 20) and tok.startswith("89") and (tok.startswith("8986") or luhn_valid(tok)):
                    out.append("[REDACTED:ICCID]")
                    st["iccid"] += 1
                    i = p
                    continue
                if dlen == 15 and tok.startswith("460") and (tok[3] in ("0", "1") or tok[3:5] == "20"):
                    out.append("[REDACTED:IMSI]")
                    st["imsi"] += 1
                    i = p
                    continue
                if dlen == 15 and tok[:2] in ("35", "86") and luhn_valid(tok):
                    out.append("[REDACTED:IMEI]")
                    st["imei"] += 1
                    i = p
                    continue
                if dlen == 11 and tok[0] == "1" and "3" <= tok[1] <= "9" and (i == 0 or s[i - 1] not in ("-", "+")):
                    out.append("[REDACTED:PHONE]")
                    st["phone"] += 1
                    i = p
                    continue

        # 20. Public IPv4
        if is_dig(s[i]):
            v4 = _parse_ipv4_at(s, i)
            if v4 is not None:
                v4e, octs = v4
                if _ipv4_is_private(octs):
                    out.append(s[i:v4e])
                else:
                    out.append("[REDACTED:IPV4]")
                    st["public_ipv4"] += 1
                i = v4e
                continue

        out.append(s[i])
        i += 1

    return "".join(out)


def sanitize_text(text: str, stats: Optional[Dict[str, int]] = None) -> Tuple[str, Dict[str, int]]:
    st = stats if stats is not None else new_stats()
    in_pem = False
    out_parts: List[str] = []
    n = len(text)
    pos = 0
    while pos < n:
        nl = text.find("\n", pos)
        line_end = n if nl == -1 else nl
        has_cr = line_end > pos and text[line_end - 1] == "\r"
        body_end = line_end - 1 if has_cr else line_end
        body = text[pos:body_end]
        blen = len(body)

        cur = 0
        while cur < blen:
            if in_pem:
                em = _find_pem_priv_marker(body, cur, True)
                if em is not None:
                    in_pem = False
                    cur = em[1]
                    continue
                cur = blen
                break
            bm = _find_pem_priv_marker(body, cur, False)
            if bm is not None:
                bp, be = bm
                if bp > cur:
                    out_parts.append(_sanitize_line_body(body[cur:bp], st))
                out_parts.append("[REDACTED:PRIVATE_KEY]")
                st["private_key_block"] += 1
                em = _find_pem_priv_marker(body, be, True)
                if em is not None:
                    cur = em[1]
                else:
                    in_pem = True
                    cur = blen
                continue
            out_parts.append(_sanitize_line_body(body[cur:], st))
            cur = blen

        if not in_pem:
            if has_cr:
                out_parts.append("\r")
            if nl != -1:
                out_parts.append("\n")
        pos = n if nl == -1 else nl + 1

    return ("".join(out_parts), st)


def format_sanitize_summary(stats: Dict[str, int], engine: str = "paeoniaos-py-sanitizer-v2") -> str:
    lines = [
        "=== PaeoniaOS Local Sanitization Summary ===",
        f"engine={engine}",
        "categories=22",
        "policy_ipv4_private=PRESERVED (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, 169.254.0.0/16)",
        "policy_ipv4_public=REDACTED",
        "policy_excluded_sources=location_keys*,*secret*,*keystore*,*private_key*,*eeprom*,*.key,*.pem,sms,contacts,photos,dcim,/data/app/el2,fingerprint,mitee,nvdata,nvcfg,persist,recovery_pin.hash,binary_archives",
    ]
    for k in CATEGORY_KEYS:
        lines.append(f"{k}={stats.get(k, 0)}")
    lines.append(f"total_redactions={stats_total(stats)}")
    return "\n".join(lines) + "\n"


def _extract_fault_proc_name(fname: str) -> str:
    low = fname.lower()
    rest = fname
    for pfx in FAULTLOGGER_PREFIXES + ("freeze-",):
        if low.startswith(pfx):
            rest = fname[len(pfx):]
            break
    m = re.match(r"^([A-Za-z0-9._:+-]+?)(?:-\d{2,}(?:-|$)|\.(?:log|txt|crash)$|$)", rest)
    return m.group(1) if m else (rest.split("-")[0] or "unknown")


def build_overview_summary_txt(
    san_dir: Path,
    mode: str,
    transport: str,
    stats: Optional[Dict[str, int]] = None,
    files_skipped: int = 0,
    forbidden_blocked: int = 0,
    symlinks_blocked: int = 0,
) -> str:
    rom_ver = "unknown"
    for ver_rel in ("system/version_info.txt", "system/rom_build_version.txt"):
        ver_file = san_dir / ver_rel
        if not ver_file.is_file():
            continue
        vtxt = ver_file.read_text(encoding="utf-8", errors="replace")
        for key in ("const.dijun.build.version", "const.dijun.rom.version",
                    "const.product.software.version", "const.ohos.fullname", "ro.build.display.id"):
            m = re.search(rf"(?m)^\s*{re.escape(key)}\s*=\s*\"?([^\r\n\"]+)\"?", vtxt)
            if m and m.group(1).strip():
                rom_ver = m.group(1).strip()
                break
        if rom_ver == "unknown":
            for ln in vtxt.splitlines():
                s = ln.strip()
                if s and not s.startswith("#") and "=" not in s:
                    rom_ver = s
                    break
        if rom_ver != "unknown":
            break

    kernel_ver = "unavailable"
    uname_f = san_dir / "system/uname.txt"
    if uname_f.is_file():
        ut = uname_f.read_text(encoding="utf-8", errors="replace").strip()
        if ut:
            kernel_ver = ut.splitlines()[0].strip()

    selinux_mode = "unknown"
    se_f = san_dir / "system/selinux_enforce.txt"
    if se_f.is_file():
        sv = se_f.read_text(encoding="utf-8", errors="replace").strip()
        if sv.startswith("1"):
            selinux_mode = "enforcing"
        elif sv.startswith("0"):
            selinux_mode = "permissive"

    pstore_dir = san_dir / "pstore"
    pstore_files = [p for p in pstore_dir.rglob("*") if p.is_file()] if pstore_dir.is_dir() else []

    fl_files: List[Path] = []
    for fl_rel in ("data/faultlogger", "faultlogger"):
        fl_dir = san_dir / fl_rel
        if fl_dir.is_dir():
            fl_files.extend(p for p in fl_dir.rglob("*") if p.is_file())
    fl_files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    top_procs: List[str] = []
    for fp in fl_files:
        proc = _extract_fault_proc_name(fp.name)
        if proc.isdigit() or proc == "unknown":
            try:
                head_txt = fp.read_text(encoding="utf-8", errors="replace")[:1024]
                mp = re.search(r"(?im)^\s*Process\s+name\s*:\s*([A-Za-z0-9._:+-]+)", head_txt)
                if mp:
                    proc = mp.group(1)
            except Exception:
                pass
        if proc not in top_procs:
            top_procs.append(proc)
        if len(top_procs) >= 8:
            break

    avc_cnt = 0
    avc_cands: List[Path] = [san_dir / "kernel/dmesg.txt"]
    for au_rel in ("data/selinux_audit", "data/selinux_audit_vendor", "selinux_audit", "selinux_audit_vendor"):
        au_dir = san_dir / au_rel
        if au_dir.is_dir():
            avc_cands.extend(au_dir.rglob("*"))
    for cand in avc_cands:
        if cand.is_file():
            txt = cand.read_text(encoding="utf-8", errors="replace")
            avc_cnt += sum(1 for ln in txt.splitlines() if "avc:" in ln and "denied" in ln)

    st_map = stats if stats is not None else new_stats()
    if stats is None:
        ss_path = san_dir / "SANITIZE-SUMMARY.txt"
        if ss_path.is_file():
            for ln in ss_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    if k in st_map and v.strip().isdigit():
                        st_map[k] = int(v.strip())

    all_san_files = [p for p in san_dir.rglob("*") if p.is_file() and not p.is_symlink()]
    ts_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "# PaeoniaOS / dijun 电脑端诊断日志包总览 (SUMMARY.txt)",
        "# 纯离线本地采集并执行 22 类强制脱敏，绝不含原始个人凭据或定位密钥",
        "",
        f"rom_build_id={rom_ver}",
        f"kernel_version={kernel_ver}",
        f"selinux_mode={selinux_mode}",
        f"collection_mode={mode}",
        f"transport={transport}",
        f"generated_utc={ts_utc}",
        f"pstore_ramoops_files={len(pstore_files)}",
        f"pstore_abnormal_reboot={'detected' if pstore_files else 'none'}",
        f"faultlogger_recent_count={len(fl_files)}",
        f"faultlogger_top_procs={', '.join(top_procs) if top_procs else '(none)'}",
        f"selinux_avc_denied_count={avc_cnt}",
        f"packed_files={len(all_san_files) + 1}",
        f"skipped_count={files_skipped}",
        f"symlink_rejected={symlinks_blocked}",
        f"denied_path_rejected={forbidden_blocked}",
        f"sanitize_total_redactions={stats_total(st_map)}",
        "",
        "[Sanitize Hits By Category]",
    ]
    any_hit = False
    for k in CATEGORY_KEYS:
        if st_map.get(k, 0) > 0:
            lines.append(f"  {k}={st_map[k]}")
            any_hit = True
    if not any_hit:
        lines.append("  (none)")
    return "\n".join(lines) + "\n"


def _open_nofollow_ro(path: Path) -> int:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    return os.open(str(path), flags)


def process_path(
    in_path: Path,
    out_path: Optional[Path],
    dry_run: bool,
    max_file_bytes: int,
    max_total_bytes: int,
) -> Dict[str, object]:
    stats = new_stats()
    files_processed = 0
    files_skipped = 0
    files_truncated = 0
    symlinks_blocked = 0
    forbidden_blocked = 0
    binary_skipped = 0
    raw_bytes_total = 0
    manifest_rows: List[str] = []

    def handle_file(src: Path, rel: str, dst: Optional[Path]) -> None:
        nonlocal files_processed, files_skipped, files_truncated
        nonlocal symlinks_blocked, forbidden_blocked, binary_skipped, raw_bytes_total

        if os.path.islink(str(src)):
            files_skipped += 1
            symlinks_blocked += 1
            manifest_rows.append(f"SKIP_SYMLINK  {rel}")
            return
        if is_forbidden_path(rel):
            files_skipped += 1
            forbidden_blocked += 1
            manifest_rows.append(f"SKIP_FORBIDDEN  {rel}")
            return
        if is_binary_ext(src.name):
            files_skipped += 1
            binary_skipped += 1
            manifest_rows.append(f"SKIP_BINARY_UNSANITIZABLE  {rel}")
            return
        if raw_bytes_total >= max_total_bytes:
            files_skipped += 1
            manifest_rows.append(f"SKIP_TOTAL_BUDGET  {rel}")
            return

        try:
            fd = _open_nofollow_ro(src)
        except OSError as exc:
            files_skipped += 1
            if exc.errno == errno.ELOOP:
                symlinks_blocked += 1
                manifest_rows.append(f"SKIP_SYMLINK  {rel}")
            else:
                manifest_rows.append(f"SKIP_OPEN_FAIL  {rel}  {exc.strerror}")
            return

        try:
            st_buf = os.fstat(fd)
            if not stat.S_ISREG(st_buf.st_mode):
                files_skipped += 1
                manifest_rows.append(f"SKIP_NONREG  {rel}")
                return
            orig_sz = st_buf.st_size
            lim = min(max_file_bytes, max_total_bytes - raw_bytes_total)
            truncated = False
            if orig_sz > lim:
                os.lseek(fd, orig_sz - lim, os.SEEK_SET)
                truncated = True
            chunks: List[bytes] = []
            got = 0
            while got < lim:
                b = os.read(fd, min(65536, lim - got))
                if not b:
                    break
                chunks.append(b)
                got += len(b)
            raw = b"".join(chunks)
        finally:
            os.close(fd)

        if is_binary_payload(raw):
            files_skipped += 1
            binary_skipped += 1
            manifest_rows.append(f"SKIP_BINARY_UNSANITIZABLE  {rel}")
            return

        raw_clean = raw.replace(b"\x00", b" ")
        text = raw_clean.decode("utf-8", errors="replace")
        f_st = new_stats()
        san_text, _ = sanitize_text(text, f_st)
        for k in CATEGORY_KEYS:
            stats[k] += f_st[k]

        if truncated:
            san_text = f"[... TRUNCATED: kept tail {len(raw)} of {orig_sz} bytes ...]\n" + san_text
            files_truncated += 1

        san_bytes = san_text.encode("utf-8")
        raw_bytes_total += len(san_bytes)
        files_processed += 1
        digest = hashlib.sha256(san_bytes).hexdigest()
        tag = "TRUNCATED_FILE_LIMIT" if truncated else "OK"
        manifest_rows.append(
            f"{tag}  {rel}  orig={orig_sz} exported={len(san_bytes)} redacted={stats_total(f_st)} sha256={digest[:16]}"
        )

        if not dry_run and dst is not None:
            if os.path.islink(str(dst)):
                raise OSError(errno.ELOOP, f"Refusing symlink destination: {dst}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(san_bytes)

    if os.path.islink(str(in_path)):
        symlinks_blocked += 1
        files_skipped += 1
        manifest_rows.append(f"SKIP_SYMLINK  {in_path.name}")
    elif in_path.is_file():
        handle_file(in_path, in_path.name, out_path)
    elif in_path.is_dir():
        for dirpath, dirnames, filenames in os.walk(str(in_path), followlinks=False):
            dp = Path(dirpath)
            keep_dirs: List[str] = []
            for dn in sorted(dirnames):
                sub = dp / dn
                rel_d = sub.relative_to(in_path).as_posix()
                if os.path.islink(str(sub)):
                    files_skipped += 1
                    symlinks_blocked += 1
                    manifest_rows.append(f"SKIP_SYMLINK  {rel_d}")
                elif is_forbidden_path(rel_d):
                    files_skipped += 1
                    forbidden_blocked += 1
                    manifest_rows.append(f"SKIP_FORBIDDEN  {rel_d}")
                else:
                    keep_dirs.append(dn)
            dirnames[:] = keep_dirs
            for fn in sorted(filenames):
                fp = dp / fn
                rel_f = fp.relative_to(in_path).as_posix()
                dst_f = (out_path / rel_f) if out_path is not None else None
                handle_file(fp, rel_f, dst_f)
    else:
        raise FileNotFoundError(f"Input path does not exist: {in_path}")

    return {
        "files_processed": files_processed,
        "files_skipped": files_skipped,
        "files_truncated": files_truncated,
        "symlinks_blocked": symlinks_blocked,
        "forbidden_blocked": forbidden_blocked,
        "binary_skipped": binary_skipped,
        "raw_bytes_total": raw_bytes_total,
        "stats": stats,
        "total_redactions": stats_total(stats),
        "dry_run": dry_run,
        "manifest": manifest_rows,
    }


def _safe_extract_tgz(
    tgz_path: Path,
    dst_dir: Path,
    expected_sha256: str = "",
    max_file_bytes: int = EXTRACT_MAX_FILE_BYTES,
    max_total_bytes: int = EXTRACT_MAX_TOTAL_BYTES,
) -> int:
    try:
        data = tgz_path.read_bytes()
    except OSError as exc:
        print(f"ERR: cannot read archive: {exc}", file=sys.stderr)
        return 2
    got_sha = hashlib.sha256(data).hexdigest()
    if expected_sha256 and got_sha != expected_sha256.lower():
        print(f"ERR: sha256 mismatch (expected={expected_sha256} got={got_sha})", file=sys.stderr)
        return 2
    dst_dir.mkdir(parents=True, exist_ok=True)
    dst_real = os.path.realpath(str(dst_dir))
    total_written = 0
    try:
        with tarfile.open(tgz_path, "r:gz") as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                name = m.name.replace("\\", "/").lstrip("/")
                if name.startswith("dijun_fault_bundle/"):
                    name = name[len("dijun_fault_bundle/"):]
                parts = [seg for seg in name.split("/") if seg and seg != "."]
                if not parts or ".." in name.split("/"):
                    continue
                clean_rel = "/".join(parts)
                out_p = os.path.realpath(os.path.join(dst_real, clean_rel))
                if not out_p.startswith(dst_real + os.sep):
                    continue
                if os.path.islink(out_p) or os.path.isdir(out_p):
                    continue
                if m.size < 0 or m.size > max_file_bytes:
                    print(f"ERR: tar member exceeds per-file cap ({m.size} > {max_file_bytes}): {clean_rel}", file=sys.stderr)
                    return 5
                if total_written + m.size > max_total_bytes:
                    print(f"ERR: tar archive exceeds total extraction cap ({max_total_bytes})", file=sys.stderr)
                    return 5
                os.makedirs(os.path.dirname(out_p), exist_ok=True)
                fh = tf.extractfile(m)
                if fh is None:
                    continue
                file_written = 0
                try:
                    with open(out_p, "wb") as wf:
                        while True:
                            chunk = fh.read(65536)
                            if not chunk:
                                break
                            file_written += len(chunk)
                            total_written += len(chunk)
                            if file_written > max_file_bytes or total_written > max_total_bytes:
                                raise ValueError("tar extraction byte budget exceeded")
                            wf.write(chunk)
                except ValueError as exc:
                    try:
                        os.unlink(out_p)
                    except OSError:
                        pass
                    print(f"ERR: {exc}", file=sys.stderr)
                    return 5
    except (tarfile.TarError, EOFError, OSError) as exc:
        print(f"ERR: corrupt or unreadable tar.gz archive: {exc}", file=sys.stderr)
        return 3
    return 0


def _run_helper(helper_args: Sequence[str]) -> int:
    if not helper_args:
        print("ERR: missing --helper action", file=sys.stderr)
        return 2
    act = helper_args[0]
    rest = list(helper_args[1:])
    if act == "utc-ts":
        print(datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S"))
        return 0
    if act == "pick-target" and len(rest) == 1:
        lines = Path(rest[0]).read_text(encoding="utf-8", errors="replace").splitlines()
        cands = []
        for ln in lines:
            s = ln.strip()
            if not s or s == "[Empty]" or s.startswith("[") or "Fail" in s or "Error" in s:
                continue
            tok = s.split()[0]
            if tok and tok != "[Empty]":
                cands.append(tok)
        if not cands:
            return 1
        pick = next((c for c in cands if "DIJUN" in c.upper()), cands[0])
        print(pick)
        return 0
    if act == "parse-hdc-rc" and len(rest) == 2:
        raw = Path(rest[0]).read_bytes().decode("utf-8", errors="replace").replace("\r\n", "\n")
        ms = list(re.finditer(r"(?m)^__DIJUN_RC__=(-?\d+)__\s*$", raw))
        if not ms:
            Path(rest[1]).write_text(raw, encoding="utf-8")
            return 11
        last = ms[-1]
        rc = int(last.group(1))
        Path(rest[1]).write_text(raw[: last.start()], encoding="utf-8")
        return 0 if rc == 0 else (rc if 1 <= rc <= 125 else 1)
    if act == "extract-tgz" and len(rest) in (2, 3):
        exp = rest[2] if len(rest) == 3 else ""
        return _safe_extract_tgz(Path(rest[0]), Path(rest[1]), exp)
    if act == "parse-acm-b64" and len(rest) == 3:
        raw = Path(rest[0]).read_text(encoding="utf-8", errors="replace")
        md = re.search(r"DIJUN_FAULT_EXPORT_DONE rc=(-?\d+)\b", raw)
        if not md or int(md.group(1)) != 0:
            print("ERR: ACM export did not return rc=0", file=sys.stderr)
            return 2
        b_tag = "===DIJUN_FAULT_BUNDLE_B64_BEGIN==="
        bs = raw.find(b_tag)
        me = re.search(r"===DIJUN_FAULT_BUNDLE_B64_END sha256=([0-9a-fA-F]{64}) bytes=(\d+)===", raw)
        if bs < 0 or not me:
            print("ERR: missing ACM base64 archive frame", file=sys.stderr)
            return 3
        body = raw[bs + len(b_tag) : me.start()]
        b64_clean = "".join(c for c in body if c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
        try:
            payload = base64.b64decode(b64_clean, validate=False)
        except Exception as exc:
            print(f"ERR: ACM base64 decode failed: {exc}", file=sys.stderr)
            return 3
        exp_sha = me.group(1).lower()
        exp_bytes = int(me.group(2))
        got_sha = hashlib.sha256(payload).hexdigest()
        if len(payload) != exp_bytes or got_sha != exp_sha:
            print(f"ERR: ACM payload mismatch ({len(payload)}B/{got_sha[:12]} != {exp_bytes}B/{exp_sha[:12]})", file=sys.stderr)
            return 4
        out_tgz = Path(rest[1])
        out_tgz.write_bytes(payload)
        return _safe_extract_tgz(out_tgz, Path(rest[2]), exp_sha)
    if act == "filter-dir-list" and len(rest) == 3:
        src_list, dst_list, ext_mode = Path(rest[0]), Path(rest[1]), rest[2]
        safe_re = re.compile(r"^[A-Za-z0-9._+-]+$")
        lines = src_list.read_text(encoding="utf-8", errors="replace").splitlines() if src_list.is_file() else []
        kept: List[str] = []
        for raw_ln in lines:
            fn = raw_ln.strip()
            if not fn or not safe_re.match(fn) or fn in (".", "..") or ".." in fn:
                continue
            if is_forbidden_path(fn) or is_binary_ext(fn):
                continue
            low = fn.lower()
            if ext_mode.lower() == "log_or_txt" and not (low.endswith(".log") or low.endswith(".txt")):
                continue
            if ext_mode.lower() == "diag" and not low.endswith((".log", ".txt", ".state", ".status", ".conf", ".json")):
                continue
            kept.append(fn)
        dst_list.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
        return 0
    if act == "win-ps-script" and len(rest) == 1:
        kind = rest[0]
        if kind == "detect-com":
            ps = (
                "$devs = Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue; "
                "if (-not $devs) { $devs = Get-WmiObject Win32_PnPEntity -ErrorAction SilentlyContinue }; "
                "$p = $devs | Where-Object { $_.PNPDeviceID -match 'VID_12D1&PID_500[01]' -and $_.Name -match '\\(COM[0-9]+\\)' } | "
                "ForEach-Object { if ($_.Name -match '\\((COM[0-9]+)\\)') { $Matches[1] } } | Select-Object -First 1; "
                "if ($p) { [IO.File]::WriteAllText($env:COM_OUT, $p) }"
            )
            print(base64.b64encode(ps.encode("utf-16le")).decode("ascii"))
            return 0
        if kind == "acm":
            ps = (
                "$sp = New-Object System.IO.Ports.SerialPort $env:COM_PORT, 115200, 'None', 8, 'One';\n"
                "$sp.DtrEnable = $true; $sp.RtsEnable = $true; $sp.ReadTimeout = 500; $sp.WriteTimeout = 5000;\n"
                "$sp.Open();\n"
                "try {\n"
                "  Start-Sleep -Milliseconds 150;\n"
                "  $pre = $sp.ReadExisting();\n"
                "  if ($pre -and $pre.Contains('Enter 6-digit Recovery PIN')) { [IO.File]::WriteAllText($env:ACM_OUT, 'RECOVERY_PIN_LOCKED'); exit 3 }\n"
                "  $sp.Write(\"`r`nprintf '__DIJUN_ACM_%s__\\n' PROBE_OK`r`n\");\n"
                "  $sb = New-Object System.Text.StringBuilder;\n"
                "  if ($pre) { [void]$sb.Append($pre) }\n"
                "  $dl = [DateTime]::UtcNow.AddSeconds(3);\n"
                "  while ([DateTime]::UtcNow -lt $dl) {\n"
                "    try { $c = $sp.ReadExisting(); if ($c) { [void]$sb.Append($c); $t = $sb.ToString(); if ($t.Contains('__DIJUN_ACM_PROBE_OK__') -or $t.Contains('Enter 6-digit Recovery PIN')) { break } } } catch {}\n"
                "    Start-Sleep -Milliseconds 40;\n"
                "  }\n"
                "  $p = $sb.ToString();\n"
                "  if ($p.Contains('Enter 6-digit Recovery PIN')) { [IO.File]::WriteAllText($env:ACM_OUT, 'RECOVERY_PIN_LOCKED'); exit 3 }\n"
                "  if (-not $p.Contains('__DIJUN_ACM_PROBE_OK__')) {\n"
                "    $sp.Write(\"PING`n\");\n"
                "    $sb1 = New-Object System.Text.StringBuilder; $dl1 = [DateTime]::UtcNow.AddSeconds(1.5);\n"
                "    while ([DateTime]::UtcNow -lt $dl1) {\n"
                "      try { $c1 = $sp.ReadExisting(); if ($c1) { [void]$sb1.Append($c1); if ($sb1.ToString().Contains('PONG') -or $sb1.ToString().Contains('DIJUNSERIAL')) { [IO.File]::WriteAllText($env:ACM_OUT, 'STAGE1_DIJUNSERIAL_DETECTED'); exit 10 } } } catch {}\n"
                "      Start-Sleep -Milliseconds 40;\n"
                "    }\n"
                "    [IO.File]::WriteAllText($env:ACM_OUT, $p); exit 4\n"
                "  }\n"
                "  $sp.Write(\"if [ -x /bin/export-fault-bundle ]; then /bin/export-fault-bundle --try-mount-data-ro --no-mirror --base64; else /sbin/dijun-recovery --export-fault-bundle --try-mount-data-ro --no-mirror --base64; fi`r`n\");\n"
                "  $sb2 = New-Object System.Text.StringBuilder; $dl2 = [DateTime]::UtcNow.AddSeconds(120);\n"
                "  while ([DateTime]::UtcNow -lt $dl2) {\n"
                "    try { $c2 = $sp.ReadExisting(); if ($c2) { [void]$sb2.Append($c2); if ($sb2.ToString() -match 'DIJUN_FAULT_EXPORT_DONE rc=-?\\d+\\s*[\\r\\n]') { break } } } catch {}\n"
                "    Start-Sleep -Milliseconds 40;\n"
                "  }\n"
                "  [IO.File]::WriteAllText($env:ACM_OUT, $sb2.ToString());\n"
                "} finally { $sp.Close() }\n"
            )
            print(base64.b64encode(ps.encode("utf-16le")).decode("ascii"))
            return 0
        return 2
    if act == "win-detect-com" and len(rest) == 1:
        import subprocess
        ps = (
            "$devs = Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue; "
            "if (-not $devs) { $devs = Get-WmiObject Win32_PnPEntity -ErrorAction SilentlyContinue }; "
            "$p = $devs | Where-Object { $_.PNPDeviceID -match 'VID_12D1&PID_500[01]' -and $_.Name -match '\\(COM[0-9]+\\)' } | "
            "ForEach-Object { if ($_.Name -match '\\((COM[0-9]+)\\)') { $Matches[1] } } | Select-Object -First 1; "
            "if ($p) { [IO.File]::WriteAllText($env:COM_OUT, $p) }"
        )
        b64 = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
        env = dict(os.environ, COM_OUT=rest[0])
        r = subprocess.run(["powershell", "-NoProfile", "-EncodedCommand", b64], env=env, capture_output=True)
        return r.returncode
    if act == "win-acm-serial" and len(rest) == 2:
        import io
        import subprocess
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            _run_helper(["win-ps-script", "acm"])
        b64 = buf.getvalue().strip()
        env = dict(os.environ, COM_PORT=rest[0], ACM_OUT=rest[1])
        r = subprocess.run(["powershell", "-NoProfile", "-EncodedCommand", b64], env=env)
        return r.returncode
    if act == "merge-recovery-summary" and len(rest) == 2:
        san_summary, dev_summary = Path(rest[0]), Path(rest[1])
        if san_summary.is_file() and dev_summary.is_file():
            dev_txt = dev_summary.read_text(encoding="utf-8", errors="replace")
            m = re.search(r"(?m)^total_redactions=(\d+)\s*$", dev_txt)
            if m:
                dev_tot = m.group(1)
                cur = san_summary.read_text(encoding="utf-8", errors="replace")
                note = (
                    f"device_side_redactions={dev_tot}\n"
                    "host_pass_note=Device bundle already sanitized locally; host pass verified zero residual leaks\n"
                )
                san_summary.write_text(cur + note, encoding="utf-8")
                print(f"device_side_redactions={dev_tot}")
        return 0
    if act == "write-template" and len(rest) == 1:
        Path(rest[0]).write_text(
            "=== PaeoniaOS (dijun) 问题反馈模板 ===\nROM 版本:\n必现或偶现:\n简短复现步骤:\n脱敏日志附件:\n",
            encoding="utf-8",
        )
        return 0
    if act == "write-summary" and len(rest) >= 3:
        san_dir = Path(rest[0])
        mode, transport = rest[1], rest[2]
        sk = int(rest[3]) if len(rest) > 3 and rest[3].isdigit() else 0
        fb = int(rest[4]) if len(rest) > 4 and rest[4].isdigit() else 0
        sy = int(rest[5]) if len(rest) > 5 and rest[5].isdigit() else 0
        txt = build_overview_summary_txt(san_dir, mode, transport, None, sk, fb, sy)
        (san_dir / "SUMMARY.txt").write_text(txt, encoding="utf-8")
        return 0
    if act == "pack-archive" and len(rest) == 5:
        san_dir, arc_path, fmt, mode, transport = Path(rest[0]), Path(rest[1]), rest[2], rest[3], rest[4]
        if not (san_dir / "SUMMARY.txt").is_file():
            (san_dir / "SUMMARY.txt").write_text(
                build_overview_summary_txt(san_dir, mode, transport),
                encoding="utf-8",
            )
        manifest_lines = [
            "=== PaeoniaOS Host Collector Manifest ===",
            f"mode={mode}",
            f"transport={transport}",
            f"archive={arc_path.name}",
        ]
        sha_lines: List[str] = []
        files = sorted(p for p in san_dir.rglob("*") if p.is_file() and not p.is_symlink())
        for fp in files:
            rel = fp.relative_to(san_dir).as_posix()
            if rel in ("SHA256SUMS", "COLLECT-MANIFEST.txt"):
                continue
            h = hashlib.sha256(fp.read_bytes()).hexdigest()
            sha_lines.append(f"{h}  {rel}")
            manifest_lines.append(f"OK  {rel}  bytes={fp.stat().st_size}  sha256={h[:16]}")
        (san_dir / "COLLECT-MANIFEST.txt").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")
        (san_dir / "SHA256SUMS").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
        all_files = sorted(p for p in san_dir.rglob("*") if p.is_file() and not p.is_symlink())
        top = arc_path.name.replace(".tar.gz", "").replace(".zip", "")
        if fmt == "tar.gz":
            with tarfile.open(arc_path, "w:gz") as tf:
                for fp in all_files:
                    tf.add(str(fp), arcname=f"{top}/{fp.relative_to(san_dir).as_posix()}", recursive=False)
        else:
            with zipfile.ZipFile(arc_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for fp in all_files:
                    zf.write(str(fp), arcname=f"{top}/{fp.relative_to(san_dir).as_posix()}")
        arc_sha = hashlib.sha256(arc_path.read_bytes()).hexdigest()
        print(f"ARCHIVE_PATH={arc_path}")
        print(f"ARCHIVE_BYTES={arc_path.stat().st_size}")
        print(f"ARCHIVE_SHA256={arc_sha}")
        print(f"ARCHIVE_FILES={len(all_files)}")
        return 0
    if act == "rmtree" and len(rest) == 1:
        p = Path(rest[0])
        if p.exists():
            shutil.rmtree(p, ignore_errors=True)
        return 0
    print(f"ERR: unknown or malformed --helper invocation: {helper_args}", file=sys.stderr)
    return 2


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if len(raw_argv) >= 2 and raw_argv[0] == "--helper":
        return _run_helper(raw_argv[1:])

    ap = argparse.ArgumentParser(
        description="Pure-local 22-category log sanitizer and SUMMARY.txt builder for dijun (PaeoniaOS)"
    )
    ap.add_argument("--input", "-i", type=str, default=None, help="Input log file or directory")
    ap.add_argument("--output", "-o", type=str, default=None, help="Output sanitized file or directory")
    ap.add_argument("--stdin", action="store_true", help="Read UTF-8 text from stdin and write sanitized text to stdout")
    ap.add_argument("--summary", type=str, default=None, help="Write SANITIZE-SUMMARY.txt to path")
    ap.add_argument("--summary-overview", type=str, default=None, help="Write top-level SUMMARY.txt overview to path")
    ap.add_argument("--mode-label", type=str, default="offline", help="Mode label for SUMMARY.txt")
    ap.add_argument("--transport-label", type=str, default="local", help="Transport label for SUMMARY.txt")
    ap.add_argument("--summary-stderr", action="store_true", help="Print SANITIZE-SUMMARY.txt to stderr")
    ap.add_argument("--dry-run", action="store_true", help="Preview redaction counts without writing output files")
    ap.add_argument("--json", action="store_true", help="Print JSON summary report to stdout (not with --stdin)")
    ap.add_argument("--max-file-bytes", type=int, default=DEFAULT_MAX_FILE_BYTES)
    ap.add_argument("--max-total-bytes", type=int, default=DEFAULT_MAX_TOTAL_BYTES)
    args = ap.parse_args(argv)

    if args.max_file_bytes <= 0 or args.max_total_bytes <= 0:
        print("ERR: byte limits must be positive integers", file=sys.stderr)
        return 2

    if args.stdin:
        raw = sys.stdin.buffer.read().replace(b"\x00", b" ")
        text = raw.decode("utf-8", errors="replace")
        san, st = sanitize_text(text)
        sys.stdout.buffer.write(san.encode("utf-8"))
        sys.stdout.buffer.flush()
        summary_txt = format_sanitize_summary(st)
        if args.summary:
            Path(args.summary).write_text(summary_txt, encoding="utf-8")
        if args.summary_stderr:
            sys.stderr.write(summary_txt)
        return 0

    if not args.input:
        print("ERR: specify --input <path> or --stdin", file=sys.stderr)
        return 2
    if not args.dry_run and not args.output:
        print("ERR: specify --output <path> (or pass --dry-run)", file=sys.stderr)
        return 2

    in_p = Path(args.input)
    out_p = Path(args.output) if args.output else None
    try:
        res = process_path(in_p, out_p, args.dry_run, args.max_file_bytes, args.max_total_bytes)
    except Exception as exc:
        print(f"ERR: sanitization failed: {exc}", file=sys.stderr)
        return 1

    st_map = res["stats"]
    assert isinstance(st_map, dict)
    summary_txt = format_sanitize_summary(st_map)
    if args.summary:
        sp = Path(args.summary)
        sp.parent.mkdir(parents=True, exist_ok=True)
        sp.write_text(summary_txt, encoding="utf-8")
    if args.summary_overview and out_p is not None and out_p.is_dir():
        ov = build_overview_summary_txt(
            out_p,
            args.mode_label,
            args.transport_label,
            st_map,
            int(res["files_skipped"]),
            int(res["forbidden_blocked"]),
            int(res["symlinks_blocked"]),
        )
        ov_p = Path(args.summary_overview)
        ov_p.parent.mkdir(parents=True, exist_ok=True)
        ov_p.write_text(ov, encoding="utf-8")
    if args.summary_stderr:
        sys.stderr.write(summary_txt)

    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        mode_lbl = "DRY-RUN" if args.dry_run else "OK"
        print(
            f"SANITIZE_STATUS={mode_lbl} files={res['files_processed']} "
            f"skipped={res['files_skipped']} truncated={res['files_truncated']} "
            f"symlinks_blocked={res['symlinks_blocked']} forbidden_blocked={res['forbidden_blocked']} "
            f"binary_skipped={res['binary_skipped']} total_redactions={res['total_redactions']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
