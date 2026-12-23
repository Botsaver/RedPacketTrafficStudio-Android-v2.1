#!/usr/bin/env python3
"""
WePlay UDP 11000 KCP Client & Lossless Protocol Inspector (Python 3.10+, stdlib only)
- Read/observe-only inspector: never sends claim/action packets such as 2:41.
- Preserves strict KCP out-of-order reassembly, secret masking, and exact wire builders.
- Fixes una=0 reset masking, adds app-level stall detection, optional real-client startup
  and sync-poll A/B flags, zero-truncation packed-varint logging, and full decoding for
  f2047/f2047.f8, 1001:1, 1001:2, 1001:3, 2:1 (with diff & UUID scan), 2:72, and 2:81.
- Outputs:
    1) public_room_<id>_log.txt       (full human-readable trace, zero packed-varint truncation)
    2) public_room_<id>_events.jsonl  (structured JSON events + raw hex on key/unmapped packets)
    3) public_room_<id>_summary.json  (complete catalog, rain_tracking, KCP/una_resets, room state)
"""

import argparse
import asyncio
import collections
import datetime
import json
import math
import os
import random
import re
import struct
import time
import traceback
import uuid
import zlib
from urllib.parse import urlparse, parse_qs
from typing import Any, Dict, List, Optional, Set, Tuple

# ==============================================================================
# CONFIGURATION
# ==============================================================================
SERVER_HOST = "172.65.178.124"  # Captured live WePlay UDP/KCP gateway from the supplied 2026-12-22 session (port 11000)
SERVER_PORT = 11000

MY_UID = 288013944
TOKEN = "f6d2faaa0055f71202395a4661be4c4e"
CLIENT_IP = "192.168.1.2"
APP_VERSION = "6.10.6"
LANG = "en"
WPDID = "wpdid_QVdhrvBnE2pJzCbk+P90aWjBF0pNvNlfBMhI44BQcE2Ga+y06z/3BNeYjhwUpuVz1iqnl20132/Z2T7MNsfwrA=="

ROOM_ID = 12439089              # Default public voice room ID (override with --room)

HEARTBEAT_INTERVAL_SEC = 3.0
KCP_CMD_PUSH = 81   # 0x51
KCP_CMD_ACK  = 82   # 0x52
KCP_CMD_WASK = 83   # 0x53
KCP_CMD_WINS = 84   # 0x54
KCP_CMD_NAMES = {
    KCP_CMD_PUSH: "PUSH",
    KCP_CMD_ACK:  "ACK",
    KCP_CMD_WASK: "WASK",
    KCP_CMD_WINS: "WINS",
}
KCP_WND = 1024

VERBOSE_CONSOLE = True
LOG_KCP_PACKETS = True
LOG_RAW_HEX_ALL = False
USE_STRICT_KCP_RCV_NXT = True
HEARTBEAT_F14_ROOM = False
MAX_RETX_ATTEMPTS = 8
RETX_INITIAL_SEC = 0.60
RETX_MAX_SEC = 3.00
STALL_WARN_SEC = 10.0
GAP_WARN_SEC = 3.0
MAX_DECODE_DEPTH = 10
UNMAPPED_SAMPLES_PER_KEY = 5

IST = datetime.timezone(datetime.timedelta(hours=5, minutes=30))
UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)

# Exact capability list (f6, f11, f15, f16) from captured packet #22
ROOM_CAPABILITIES_BYTES = bytes.fromhex(
    "30 35 58 1A 7A B8 06 12 03 08 F2 07 12 03 08 EB 0F 12 03 08 A0 08 12 03 08 9B 08 12 02 08 2F 12 03 08 9C 08 12 03 08 FA 07 12 06 08 D7 0F 10 E9 01 12 03 08 E1 08 12 03 08 F0 0F 12 03 08 B9 08 12 03 08 F2 2E 12 03 08 81 08 12 03 08 C3 08 12 03 08 EA 07 12 03 08 AF 1F 12 02 08 23 12 02 08 19 12 03 08 EC 07 12 03 08 F1 2E 12 02 08 42 12 03 08 AE 08 12 03 08 C7 08 12 03 08 E0 0F 12 03 08 E2 08 12 02 08 2A 12 04 08 3C 10 1D 12 03 08 95 08 12 02 08 2C 12 03 08 82 10 12 03 08 8B 17 12 03 08 F3 07 12 03 08 96 08 12 02 08 28 12 03 08 F4 07 12 03 08 E3 0F 12 03 08 AF 08 12 03 08 80 08 12 03 08 85 08 12 03 08 D6 08 12 03 08 D8 08 12 03 08 C6 08 12 03 08 DE 08 12 03 08 E8 0F 12 03 08 DB 0F 12 02 08 21 12 03 08 E9 07 12 02 08 31 12 03 08 A6 08 12 03 08 98 08 12 02 08 0B 12 03 08 E3 08 12 03 08 F1 07 12 03 08 E2 0F 12 03 08 DB 08 12 02 08 15 12 02 08 20 12 02 08 1F 12 03 08 E5 0F 12 02 08 24 12 03 08 E1 0F 12 02 08 0F 12 03 08 B9 17 12 03 08 D4 0F 12 03 08 DC 0F 12 02 08 3F 12 03 08 FD 07 12 03 08 F1 0F 12 03 08 E6 0F 12 03 08 BA 09 12 02 08 1E 12 03 08 93 08 12 02 08 44 12 03 08 F3 0F 12 03 08 DF 08 12 03 08 C4 08 12 03 08 F9 07 12 03 08 A8 08 12 03 08 8A 10 12 03 08 EA 0F 12 02 08 1A 12 03 08 F2 0F 12 02 08 08 12 03 08 D7 08 12 03 08 97 08 12 02 08 27 12 03 08 FB 07 12 03 08 A4 08 12 03 08 B3 08 12 03 08 88 08 12 03 08 D5 0F 12 03 08 EE 0F 12 03 08 9A 08 12 03 08 DD 0F 12 03 08 AD 1F 12 03 08 DC 08 12 03 08 FC 07 12 03 08 ED 07 12 03 08 B2 1F 12 03 08 AA 08 12 03 08 D8 0F 12 03 08 86 17 12 02 08 26 12 02 08 41 12 03 08 92 08 12 06 08 91 08 10 F3 01 12 03 08 AE 1F 12 03 08 FE 07 12 03 08 F8 0F 12 02 08 29 12 03 08 FE 0F 12 02 08 40 12 03 08 EF 0F 12 02 08 36 12 02 08 32 12 03 08 EC 0F 12 03 08 89 08 12 02 08 05 12 02 08 30 12 02 08 3D 12 02 08 22 12 03 08 F4 0F 12 03 08 C2 08 12 03 08 E6 08 12 02 08 3A 12 03 08 A5 08 12 03 08 F0 07 12 03 08 87 08 12 03 08 DD 08 12 03 08 AC 08 12 03 08 E4 08 12 02 08 02 12 02 08 3B 12 03 08 8B 08 12 03 08 AD 08 12 03 08 86 08 12 03 08 B4 08 12 03 08 90 08 12 03 08 E5 08 12 03 08 A7 08 12 03 08 DA 08 12 03 08 D9 08 12 03 08 FD 0F 12 03 08 87 17 12 02 08 39 12 02 08 33 12 03 08 9D 08 12 03 08 B0 1F 12 03 08 E7 0F 12 02 08 01 12 02 08 2E 12 02 08 07 12 02 08 3E 12 02 08 14 12 03 08 E4 0F 12 03 08 EB 07 12 03 08 99 08 12 02 08 35 12 03 08 B5 08 12 03 08 D2 0F 12 02 08 43 12 02 08 37 12 02 08 38 12 03 08 D9 0F 12 03 08 A9 08 12 03 08 E0 08 12 03 08 C5 08 12 03 08 DE 0F 12 02 08 25 12 03 08 E9 0F 12 02 08 10 12 03 08 D6 0F 12 02 08 2D 80 01 01"
)

# Observed (svc, cmd) labels — unverified meanings explicitly marked with (?)
KNOWN_SVC_CMD: Dict[Tuple[int, int], str] = {
    (1, 1):    "AUTH",
    (1, 2):    "HEARTBEAT_TIME",
    (2, 1):    "ROOM_SYNC_POLL",
    (2, 4):    "JOIN_ROOM",
    (2, 41):   "RAIN_CLAIM_SUBMIT",
    (2, 72):   "ROOM_LEADERBOARD",
    (2, 76):   "ROOM_CMD_76_EMPTY(?)",
    (2, 81):   "ROOM_UID_PAGE(?)",
    (2, 2086): "STARTUP_2086(?)",
    (2, 2112): "ROOM_MEMBER_QUERY_2112(?)",
    (2, 2128): "ROOM_FEATURE_QUERY_2128(?)",
    (5, 1):    "INIT_LIST_5(?)",
    (7, 1):    "INIT_LIST_7(?)",
    (10, 12):  "ROOM_SVC10_CMD12(?)",
    (20, 1):   "INTERSTELLAR_STATE(?)",
    (20, 410): "SVC20_TIERS_410(?)",
    (1001, 1): "ROOM_MSG_OR_ACTION_PUSH",
    (1001, 2): "ROOM_STATE_PUSH",
    (1001, 3): "GIFT_PUSH",
}

SEAT_STATE_LABELS = {
    1: "open(?)",
    3: "occupied(?)",
    4: "locked_or_empty_4(?)",
}

STATE_PUSH_TYPE_LABELS = {
    1:    "USER_JOIN",
    2:    "USER_LEAVE",
    3:    "SEAT_UPDATE_3(?)",
    28:   "RAIN_DROP_START",
    49:   "LEADERBOARD_TOP3",
    51:   "STATE_EVENT_51(?)",
    2053: "RAIN_COUNTDOWN",
    2070: "MEMBER_UPDATE_2070(?)",
}

KNOWN_GIFT_F10_KEYS = {
    "I111i1Ii",
    "add_fuel_hit",
    "combo_id",
    "return_type_list",
    "show_family_name_list",
    "show_family_img_list",
    "gift_banner_tail",
    "combo_times",
    "combo_desc",
    "fuel_hit_total",
    "loot_gift_return_list",
}

# ==============================================================================
# HELPERS: SECRET MASKING, TIMESTAMPS, ARRAY STATS
# ==============================================================================
def mask_secret(val: str) -> str:
    if len(val) <= 10:
        return "***"
    return f"{val[:4]}...{val[-4:]} (len={len(val)})"


def fmt_epoch_hint(val: int) -> str:
    if 1_600_000_000_000 <= val <= 2_200_000_000_000:
        dt = datetime.datetime.fromtimestamp(val / 1000.0, tz=IST)
        return f"ts_ms={dt.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]} IST"
    if 1_600_000_000 <= val <= 2_200_000_000:
        dt = datetime.datetime.fromtimestamp(val, tz=IST)
        return f"ts_s={dt.strftime('%Y-%m-%d %H:%M:%S')} IST"
    return ""


def fmt_ts_ms(val: Any) -> str:
    if isinstance(val, int) and 1_600_000_000_000 <= val <= 2_200_000_000_000:
        return datetime.datetime.fromtimestamp(val / 1000.0, tz=IST).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " IST"
    return str(val)


def analyze_int_sequence(vals: List[int]) -> Dict[str, Any]:
    if not vals:
        return {"count": 0, "values": []}
    gaps = [vals[i + 1] - vals[i] for i in range(len(vals) - 1)]
    return {
        "count": len(vals),
        "first": vals[0],
        "last": vals[-1],
        "strictly_ascending": all(g > 0 for g in gaps),
        "min_gap": min(gaps) if gaps else 0,
        "max_gap": max(gaps) if gaps else 0,
        "values": vals,
    }


def extract_uuids(obj: Any) -> Set[str]:
    found: Set[str] = set()
    if isinstance(obj, str):
        for m in UUID_RE.findall(obj):
            found.add(m.lower())
    elif isinstance(obj, dict):
        for v in obj.values():
            found.update(extract_uuids(v))
    elif isinstance(obj, list):
        for item in obj:
            found.update(extract_uuids(item))
    return found


# ==============================================================================
# PROTOBUF ENCODER / LOSSLESS RICH DECODER + AUTO-DECOMPRESSION
# ==============================================================================
def enc_varint(val: int) -> bytes:
    if val < 0:
        val &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def pb_varint(field_num: int, val: int) -> bytes:
    return enc_varint((field_num << 3) | 0) + enc_varint(val)


def pb_bytes(field_num: int, raw: bytes) -> bytes:
    return enc_varint((field_num << 3) | 2) + enc_varint(len(raw)) + raw


def pb_str(field_num: int, text: str) -> bytes:
    return pb_bytes(field_num, text.encode("utf-8"))


def dec_varint(buf: bytes, pos: int) -> Tuple[Optional[int], int]:
    res, shift = 0, 0
    while pos < len(buf) and shift < 64:
        b = buf[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            return res, pos
        shift += 7
    return None, pos


def maybe_decompress_body(body_pb: bytes, hdr_f16: Optional[int] = None) -> Tuple[bytes, str, bool]:
    """Returns (effective_bytes, note, failed_flag)."""
    if not body_pb:
        return body_pb, "", False
    if hdr_f16 == 4 or body_pb.endswith(b"\x00\x00\xff\xff"):
        last_err = ""
        for candidate in (body_pb, body_pb + b"\x00\x00\xff\xff"):
            try:
                out = zlib.decompress(candidate, -15)
                return out, f"raw-deflate {len(body_pb)}B->{len(out)}B", False
            except zlib.error as exc:
                last_err = str(exc)
        if hdr_f16 == 4:
            return body_pb, f"DECOMPRESS_FAILED(raw-deflate): {last_err}", True
    if len(body_pb) >= 3 and body_pb[:3] == b"\x1f\x8b\x08":
        try:
            out = zlib.decompress(body_pb, 16 + zlib.MAX_WBITS)
            return out, f"gzip {len(body_pb)}B->{len(out)}B", False
        except zlib.error as exc:
            return body_pb, f"DECOMPRESS_FAILED(gzip): {exc}", True
    if len(body_pb) >= 2 and body_pb[0] == 0x78 and body_pb[1] in (0x01, 0x5E, 0x9C, 0xDA):
        try:
            out = zlib.decompress(body_pb)
            return out, f"zlib {len(body_pb)}B->{len(out)}B", False
        except zlib.error:
            pass
    return body_pb, "", False


def _pb_consumed_exact(buf: bytes) -> bool:
    pos = 0
    end = len(buf)
    while pos < end:
        tag, pos = dec_varint(buf, pos)
        if tag is None or tag <= 0:
            return False
        fn, wt = tag >> 3, tag & 7
        if fn <= 0 or fn > 100000:
            return False
        if wt == 0:
            v, pos = dec_varint(buf, pos)
            if v is None:
                return False
        elif wt == 1:
            if pos + 8 > end:
                return False
            pos += 8
        elif wt == 5:
            if pos + 4 > end:
                return False
            pos += 4
        elif wt == 2:
            ln, pos = dec_varint(buf, pos)
            if ln is None or pos + ln > end:
                return False
            pos += ln
        else:
            return False
    return pos == end


def _try_clean_utf8(chunk: bytes) -> Optional[str]:
    try:
        s = chunk.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not s or "\ufffd" in s:
        return None
    printable = 0
    for ch in s:
        o = ord(ch)
        if (32 <= o <= 126) or ch in "\r\n\t" or (o >= 0xA0 and ch.isprintable()):
            if not ch.isspace():
                printable += 1
        else:
            return None
    return s if printable > 0 else None


def _try_parse_json_recursive(text: str, depth: int = 0) -> Any:
    if depth > 4:
        return None
    s = text.strip()
    if not ((s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]"))):
        return None
    try:
        obj = json.loads(s)
    except (json.JSONDecodeError, ValueError):
        return None
    return _expand_nested_json(obj, depth + 1)


def _expand_nested_json(obj: Any, depth: int) -> Any:
    if depth > 4:
        return obj
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            if isinstance(v, str):
                nested = _try_parse_json_recursive(v, depth)
                out[k] = nested if nested is not None else v
            else:
                out[k] = _expand_nested_json(v, depth + 1)
        return out
    if isinstance(obj, list):
        return [_expand_nested_json(x, depth + 1) for x in obj]
    return obj


def _try_packed_varints(chunk: bytes) -> Optional[Dict[str, Any]]:
    if len(chunk) < 2 or len(chunk) > 4096:
        return None
    pos = 0
    vals: List[int] = []
    while pos < len(chunk):
        v, next_pos = dec_varint(chunk, pos)
        if v is None or next_pos == pos:
            return None
        vals.append(v)
        pos = next_pos
    if len(vals) < 2:
        return None
    hint = ""
    if all(10_000_000 <= v <= 999_999_999 for v in vals):
        hint = "likely_uids"
    elif all(vals[i] < vals[i + 1] for i in range(len(vals) - 1)):
        hint = "strict_ascending_seq"
    elif all(vals[i] <= vals[i + 1] for i in range(len(vals) - 1)):
        hint = "monotonic_seq"
    return {"values": vals, "hint": hint}


# Rich node format: (field_num, kind, value)
# kind in {"varint", "fixed64", "fixed32", "str", "json", "msg", "bytes", "empty", "raw_tail"}
PbFields = List[Tuple[int, str, Any]]


def decode_pb_rich(buf: bytes, depth: int = 0) -> PbFields:
    if not buf:
        return []
    if depth > MAX_DECODE_DEPTH:
        return [(0, "raw_tail", {"reason": "max_depth", "hex": buf.hex().upper(), "len": len(buf)})]
    pos = 0
    end = len(buf)
    out: PbFields = []
    while pos < end:
        start_pos = pos
        tag, next_pos = dec_varint(buf, pos)
        if tag is None or tag <= 0:
            out.append((0, "raw_tail", {"reason": "bad_tag", "offset": start_pos, "hex": buf[start_pos:].hex().upper()}))
            break
        fn, wt = tag >> 3, tag & 7
        pos = next_pos
        if wt == 0:
            v, pos = dec_varint(buf, pos)
            if v is None:
                out.append((fn, "raw_tail", {"reason": "truncated_varint", "hex": buf[start_pos:].hex().upper()}))
                break
            if v >= (1 << 63):
                v -= (1 << 64)
            out.append((fn, "varint", v))
        elif wt == 1:
            if pos + 8 > end:
                out.append((fn, "raw_tail", {"reason": "truncated_fixed64", "hex": buf[start_pos:].hex().upper()}))
                break
            u64 = struct.unpack_from("<Q", buf, pos)[0]
            s64 = struct.unpack_from("<q", buf, pos)[0]
            f64 = struct.unpack_from("<d", buf, pos)[0]
            pos += 8
            info: Dict[str, Any] = {"u64": u64}
            if s64 != u64:
                info["s64"] = s64
            if math.isfinite(f64) and (f64 == 0.0 or 1e-6 < abs(f64) < 1e12):
                info["f64"] = round(f64, 6)
            out.append((fn, "fixed64", info))
        elif wt == 5:
            if pos + 4 > end:
                out.append((fn, "raw_tail", {"reason": "truncated_fixed32", "hex": buf[start_pos:].hex().upper()}))
                break
            u32 = struct.unpack_from("<I", buf, pos)[0]
            s32 = struct.unpack_from("<i", buf, pos)[0]
            f32 = struct.unpack_from("<f", buf, pos)[0]
            pos += 4
            info = {"u32": u32}
            if s32 != u32:
                info["s32"] = s32
            if math.isfinite(f32) and (f32 == 0.0 or 1e-6 < abs(f32) < 1e9):
                info["f32"] = round(f32, 6)
            out.append((fn, "fixed32", info))
        elif wt == 2:
            ln, pos = dec_varint(buf, pos)
            if ln is None or pos + ln > end:
                out.append((fn, "raw_tail", {"reason": "truncated_len_delim", "hex": buf[start_pos:].hex().upper()}))
                break
            chunk = buf[pos : pos + ln]
            pos += ln
            if ln == 0:
                out.append((fn, "empty", ""))
            else:
                text = _try_clean_utf8(chunk)
                if text is not None:
                    parsed_json = _try_parse_json_recursive(text)
                    if parsed_json is not None:
                        out.append((fn, "json", {"raw": text, "parsed": parsed_json}))
                    else:
                        out.append((fn, "str", text))
                elif _pb_consumed_exact(chunk):
                    sub = decode_pb_rich(chunk, depth + 1)
                    out.append((fn, "msg", sub))
                else:
                    blob: Dict[str, Any] = {"len": ln, "hex": chunk.hex().upper()}
                    packed = _try_packed_varints(chunk)
                    if packed is not None:
                        blob["packed_varints"] = packed["values"]
                        if packed["hint"]:
                            blob["hint"] = packed["hint"]
                    out.append((fn, "bytes", blob))
        else:
            out.append((fn, "raw_tail", {"reason": f"wire_type_{wt}", "offset": start_pos, "hex": buf[start_pos:].hex().upper()}))
            break
    return out


def pb_get_all(fields: PbFields, fn: int) -> List[Tuple[str, Any]]:
    return [(kind, val) for f, kind, val in fields if f == fn]


def pb_get_first(fields: PbFields, fn: int, default: Any = None) -> Any:
    for f, _, val in fields:
        if f == fn:
            return val
    return default


def pb_extra_fields(fields: PbFields, known_fns: Set[int]) -> Dict[str, Any]:
    extras = [(fn, kind, val) for fn, kind, val in fields if fn not in known_fns]
    return pb_to_jsonable(extras) if extras else {}


def pb_to_jsonable(fields: PbFields, redact_secrets: bool = True) -> Dict[str, Any]:
    grouped: Dict[str, List[Any]] = {}
    for fn, kind, val in fields:
        key = f"f{fn}" if fn > 0 else "_raw_tail"
        if kind == "msg":
            item: Any = pb_to_jsonable(val, redact_secrets=redact_secrets)
        elif kind == "varint":
            hint = fmt_epoch_hint(val)
            item = {"v": val, "hint": hint} if hint else val
        elif kind == "json":
            item = val["parsed"]
        elif kind == "str":
            if redact_secrets and val in (TOKEN, WPDID):
                item = mask_secret(val)
            else:
                item = val
        else:
            item = val
        grouped.setdefault(key, []).append(item)
    return {k: (v[0] if len(v) == 1 else v) for k, v in grouped.items()}


def format_pb_rich(fields: PbFields, indent: str = "  ", redact_secrets: bool = True, max_repeat_show: int = 0) -> str:
    if not fields:
        return f"{indent}(empty)"
    lines: List[str] = []
    seen_repeat: Dict[int, int] = collections.Counter()
    total_repeat: Dict[int, int] = collections.Counter(fn for fn, _, _ in fields)

    for fn, kind, val in fields:
        seen_repeat[fn] += 1
        if max_repeat_show > 0 and total_repeat[fn] > max_repeat_show:
            if seen_repeat[fn] == max_repeat_show + 1:
                lines.append(f"{indent}... ({total_repeat[fn] - max_repeat_show} more f{fn} items; full list in jsonl/summary)")
                continue
            if seen_repeat[fn] > max_repeat_show:
                continue

        if kind == "msg":
            lines.append(f"{indent}f{fn}: {{")
            lines.append(format_pb_rich(val, indent + "  ", redact_secrets=redact_secrets, max_repeat_show=max_repeat_show))
            lines.append(f"{indent}}}")
        elif kind == "varint":
            hint = fmt_epoch_hint(val)
            suffix = f"  # {hint}" if hint else ""
            lines.append(f"{indent}f{fn}: {val}{suffix}")
        elif kind == "str":
            shown = mask_secret(val) if (redact_secrets and val in (TOKEN, WPDID)) else val
            if "\n" in shown:
                lines.append(f"{indent}f{fn}: {json.dumps(shown, ensure_ascii=False)}")
            else:
                lines.append(f'{indent}f{fn}: "{shown}"')
        elif kind == "json":
            pretty_j = json.dumps(val["parsed"], ensure_ascii=False)
            lines.append(f"{indent}f{fn} [JSON]: {pretty_j}")
        elif kind == "empty":
            lines.append(f'{indent}f{fn}: ""')
        elif kind == "bytes":
            extra = ""
            if "packed_varints" in val:
                pv = val["packed_varints"]
                hlabel = f" [{val['hint']}]" if val.get("hint") else ""
                # No truncation: print every single integer in full
                extra = f"\n{indent}    packed_varints({len(pv)}){hlabel}: {pv}"
            lines.append(f"{indent}f{fn} [BYTES {val['len']}B]: {val['hex']}{extra}")
        elif kind in ("fixed32", "fixed64"):
            lines.append(f"{indent}f{fn} [{kind}]: {json.dumps(val)}")
        else:
            lines.append(f"{indent}_RAW_TAIL (f{fn}): {json.dumps(val)}")
    return "\n".join(lines)


def inspect_capabilities(raw: bytes) -> Dict[str, Any]:
    fields = decode_pb_rich(raw)
    f15 = pb_get_first(fields, 15, [])
    caps: List[Dict[str, int]] = []
    if isinstance(f15, list):
        for fn, kind, entry in f15:
            if fn == 2 and kind == "msg":
                item = {"id": pb_get_first(entry, 1)}
                ver = pb_get_first(entry, 2)
                if ver is not None:
                    item["ver"] = ver
                caps.append(item)
    return {
        "total_bytes": len(raw),
        "f6": pb_get_first(fields, 6),
        "f11": pb_get_first(fields, 11),
        "f16": pb_get_first(fields, 16),
        "f15_count": len(caps),
        "f15_with_ver": [c for c in caps if "ver" in c],
        "f15_all_sorted": sorted(caps, key=lambda x: x["id"] if isinstance(x["id"], int) else 0),
    }


def extract_packed_from_node(fields: PbFields, fn: int) -> List[int]:
    for f, kind, val in fields:
        if f == fn and kind == "bytes" and isinstance(val, dict) and "packed_varints" in val:
            return list(val["packed_varints"])
    return []


# ==============================================================================
# WEPLAY FRAME BUILDERS (EXACT WIRE FORMAT FROM REAL CAPTURES)
# ==============================================================================
def build_weplay_header(
    uid: int,
    svc: int,
    cmd: int,
    seq: int,
    include_f18: bool = True,
    f14_val: Optional[int] = None,
) -> bytes:
    parts = [
        pb_varint(1, uid),
        pb_varint(2, svc),
        pb_varint(3, cmd),
        pb_varint(4, seq),
        pb_str(5, LANG),
    ]
    if f14_val is not None:
        parts.append(pb_varint(14, f14_val))
    parts.append(pb_varint(16, 53))
    parts.append(pb_varint(17, 1))
    if include_f18:
        parts.append(pb_varint(18, 7))
    parts.append(pb_str(19, APP_VERSION))
    return b"".join(parts)


def build_auth_body(token: str, ip: str, version: str, wpdid: str) -> bytes:
    inner = b"".join([
        pb_str(1, token),
        pb_str(2, ip),
        pb_varint(3, 2),
        pb_str(4, version),
        pb_str(5, wpdid),
        pb_varint(6, 2),
        pb_varint(7, 13),
        pb_varint(10, 1),
    ])
    return pb_bytes(1, inner)


def build_public_room_join_body(password: Optional[str] = None) -> bytes:
    """svc=2, cmd=4: omits f4.f1 when password is None; sends explicit empty string for --password ''."""
    trace = f"voice_room_list|label:-1|{uuid.uuid4()}"
    parts: List[bytes] = []
    if password is not None:
        parts.append(pb_str(1, password))
    parts.append(ROOM_CAPABILITIES_BYTES)
    parts.append(pb_str(17, trace))
    return pb_bytes(4, b"".join(parts))


def wrap_weplay_frame(hdr_pb: bytes, body_pb: bytes) -> bytes:
    payload = struct.pack("<I", len(hdr_pb)) + hdr_pb + struct.pack("<I", len(body_pb)) + body_pb
    return struct.pack("<I", len(payload)) + payload


# ==============================================================================
# LIVE ROOM STATE + RED-PACKET / GIFT / SYNC-DIFF TRACKER
# ==============================================================================
def parse_f2047(node: PbFields) -> Dict[str, Any]:
    """Losslessly parses f2047 (outer past record) and optional f2047.f8 (upcoming/active rain)."""
    f5 = pb_get_first(node, 5)
    f6 = pb_get_first(node, 6)
    f7 = pb_get_first(node, 7)
    f9_vals = extract_packed_from_node(node, 9)

    outer: Dict[str, Any] = {
        "sender_uid_f2": pb_get_first(node, 2),
        "uuid_f3": pb_get_first(node, 3),
        "duration_ms_f4": pb_get_first(node, 4),
        "countdown_start_ms_f5": f5,
        "countdown_start_ist": fmt_ts_ms(f5) if f5 is not None else None,
        "deadline_ms_f6": f6,
        "deadline_ist": fmt_ts_ms(f6) if f6 is not None else None,
        "fire_ms_f7": f7,
        "fire_ist": fmt_ts_ms(f7) if f7 is not None else None,
        "deltas_ms": {
            "fire_minus_countdown_f7_f5": (f7 - f5) if isinstance(f7, int) and isinstance(f5, int) else None,
            "deadline_minus_fire_f6_f7": (f6 - f7) if isinstance(f6, int) and isinstance(f7, int) else None,
            "deadline_minus_countdown_f6_f5": (f6 - f5) if isinstance(f6, int) and isinstance(f5, int) else None,
        },
        "spawn_offsets_f9": analyze_int_sequence(f9_vals),
        "extra_fields": pb_extra_fields(node, {2, 3, 4, 5, 6, 7, 8, 9}),
    }

    upcoming: Optional[Dict[str, Any]] = None
    f8 = pb_get_first(node, 8)
    if isinstance(f8, list):
        u_start = pb_get_first(f8, 4)
        u_end = pb_get_first(f8, 5)
        u_vals = extract_packed_from_node(f8, 6)
        upcoming = {
            "sender_uid_f1": pb_get_first(f8, 1),
            "uuid_f2": pb_get_first(f8, 2),
            "duration_ms_f3": pb_get_first(f8, 3),
            "countdown_start_ms_f4": u_start,
            "countdown_start_ist": fmt_ts_ms(u_start) if u_start is not None else None,
            "deadline_ms_f5": u_end,
            "deadline_ist": fmt_ts_ms(u_end) if u_end is not None else None,
            "deadline_minus_start_ms": (u_end - u_start) if isinstance(u_end, int) and isinstance(u_start, int) else None,
            "spawn_offsets_f6": analyze_int_sequence(u_vals),
            "extra_fields": pb_extra_fields(f8, {1, 2, 3, 4, 5, 6}),
        }

    return {"outer": outer, "upcoming_f8": upcoming}


class RoomStateTracker:
    def __init__(self, my_uid: int):
        self.my_uid = my_uid
        self.room_id: Optional[int] = None
        self.room_type: Optional[int] = None
        self.host_uid: Optional[int] = None
        self.title: Optional[str] = None
        self.notice: Optional[str] = None
        self.cover_url: Optional[str] = None
        self.welcome: Optional[str] = None
        self.online_count: Optional[int] = None
        self.last_rev: Optional[int] = None
        self.rev_gaps: List[Dict[str, Any]] = []
        self.seats: Dict[int, Dict[str, Any]] = {}
        self.uid_to_seat: Dict[int, int] = {}
        self.users_seen: Dict[int, str] = {}
        self.banners: List[Dict[str, Any]] = []
        self.f40_info: Dict[str, Any] = {}
        self.f2053_flag: Any = None
        self.f2058_val: Any = None

        # Rain / gift / leaderboard / poll tracking
        self.snapshot_f2047_outer: Optional[Dict[str, Any]] = None
        self.snapshot_f2047_f8: Optional[Dict[str, Any]] = None
        self.live_countdowns_2053: List[Dict[str, Any]] = []
        self.countdown_by_uuid: Dict[str, Dict[str, Any]] = {}
        self.live_drop_starts_28: List[Dict[str, Any]] = []
        self.gifts_1001_3: List[Dict[str, Any]] = []
        self.leaderboards_2_72: List[Dict[str, Any]] = []
        self.leaderboards_1001_2_49: List[Dict[str, Any]] = []
        self.member_pages_2_81: List[Dict[str, Any]] = []
        self.rain_claims_observed_2_41: List[Dict[str, Any]] = []

        self.sync_polls_2_1_count = 0
        self.prev_sync_2_1_json: Optional[Dict[str, Any]] = None
        self.prev_sync_2_1_uuids: Set[str] = set()
        self.sync_polls_2_1_diffs: List[Dict[str, Any]] = []

        # Grouped unmapped events (no flat 25-entry drop)
        self.unmapped_state_counts: Dict[str, int] = collections.Counter()
        self.unmapped_state_samples: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
        self.unmapped_msg_counts: Dict[str, int] = collections.Counter()
        self.unmapped_msg_samples: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)

    def seat_label(self, uid: Optional[int]) -> str:
        if uid is None:
            return "unknown"
        if uid in self.uid_to_seat:
            return f"seat#{self.uid_to_seat[uid]}"
        if uid == self.host_uid:
            return "host(off-seat)"
        return "audience"

    def name_label(self, uid: Optional[int]) -> str:
        if uid is None:
            return "?"
        nm = self.users_seen.get(uid)
        return f'"{nm}"' if nm else "(name_unseen)"

    def apply_snapshot(self, body: PbFields) -> List[str]:
        notes: List[str] = []
        f4 = pb_get_first(body, 4)
        if not isinstance(f4, list):
            return ["snapshot missing f4"]
        snap = pb_get_first(f4, 1)
        if not isinstance(snap, list):
            return ["snapshot missing f4.f1"]

        self.last_rev = pb_get_first(snap, 1)
        self.room_id = pb_get_first(snap, 2)
        self.room_type = pb_get_first(snap, 3)
        self.host_uid = pb_get_first(snap, 6)
        self.title = pb_get_first(snap, 7)
        self.notice = pb_get_first(snap, 8)
        self.cover_url = pb_get_first(snap, 28)
        self.online_count = pb_get_first(snap, 42)
        self.f2053_flag = pb_get_first(snap, 2053)
        self.f2058_val = pb_get_first(snap, 2058)
        self.welcome = pb_get_first(snap, 2079)

        self.seats.clear()
        self.uid_to_seat.clear()
        for kind, s in pb_get_all(snap, 5):
            if kind != "msg":
                continue
            seat_no = pb_get_first(s, 1)
            state = pb_get_first(s, 2)
            uid = pb_get_first(s, 4)
            f2004 = pb_get_first(s, 2004)
            entry = {
                "seat_no": seat_no,
                "state": state,
                "state_label": SEAT_STATE_LABELS.get(state, f"state_{state}(?)"),
                "flag_f3": pb_get_first(s, 3),
                "uid": uid,
                "f2002": pb_get_first(s, 2002),
                "f2003": pb_get_first(s, 2003),
                "f2004": pb_to_jsonable(f2004) if isinstance(f2004, list) else f2004,
                "f3000": pb_get_first(s, 3000),
                "extra_fields": pb_extra_fields(s, {1, 2, 3, 4, 2002, 2003, 2004, 3000}),
            }
            if isinstance(seat_no, int):
                self.seats[seat_no] = entry
            if isinstance(uid, int) and isinstance(seat_no, int):
                self.uid_to_seat[uid] = seat_no

        f40 = pb_get_first(snap, 40)
        if isinstance(f40, list):
            self.f40_info = {
                "uids_f2": extract_packed_from_node(f40, 2),
                "f3": pb_get_first(f40, 3),
                "f4": pb_get_first(f40, 4),
                "extra_fields": pb_extra_fields(f40, {2, 3, 4}),
            }

        self.banners = []
        for kind, b in pb_get_all(snap, 2049):
            if kind == "msg":
                self.banners.append({
                    "f2": pb_get_first(b, 2),
                    "url": pb_get_first(b, 3),
                    "icon": pb_get_first(b, 4),
                    "priority": pb_get_first(b, 5),
                })

        notes.append(
            f"[ROOM SNAPSHOT] room={self.room_id} rev={self.last_rev} host={self.host_uid} "
            f"title={self.title!r} online={self.online_count} "
            f"seats_occupied={len(self.uid_to_seat)}/{len(self.seats)} "
            f"f2053={self.f2053_flag} f2058={self.f2058_val}"
        )
        for sno in sorted(self.seats):
            st = self.seats[sno]
            extra = f" f3={st['flag_f3']}" if st["flag_f3"] is not None else ""
            if st["f2002"] is not None:
                extra += f" f2002={st['f2002']}"
            if st["f2004"] is not None:
                extra += f" f2004={st['f2004']}"
            if st["extra_fields"]:
                extra += f" extra={st['extra_fields']}"
            notes.append(f"  Seat #{sno:2d}: {st['state_label']:20s} uid={st['uid']}{extra}")
        if self.f40_info:
            uids = self.f40_info.get("uids_f2", [])
            labeled = [f"{u}({self.seat_label(u)})" for u in uids]
            notes.append(
                f"  f40: f3={self.f40_info.get('f3')} f4={self.f40_info.get('f4')} "
                f"uids({len(uids)})={', '.join(labeled)}"
            )

        f2047 = pb_get_first(snap, 2047)
        if isinstance(f2047, list):
            parsed = parse_f2047(f2047)
            self.snapshot_f2047_outer = parsed["outer"]
            self.snapshot_f2047_f8 = parsed["upcoming_f8"]
            o = parsed["outer"]
            notes.append(
                f"  [RAIN f2047 OUTER] uuid={o['uuid_f3']} sender={o['sender_uid_f2']} "
                f"dur={o['duration_ms_f4']}ms start={o['countdown_start_ist']} "
                f"fire={o['fire_ist']} deadline={o['deadline_ist']} "
                f"deltas_ms={o['deltas_ms']} f9_count={o['spawn_offsets_f9']['count']}"
            )
            if o["spawn_offsets_f9"]["count"]:
                notes.append(f"    f2047.f9 FULL offsets: {o['spawn_offsets_f9']['values']}")
            if parsed["upcoming_f8"]:
                u = parsed["upcoming_f8"]
                notes.append(
                    f"  [RAIN f2047.f8 UPCOMING!] uuid={u['uuid_f2']} sender={u['sender_uid_f1']} "
                    f"dur={u['duration_ms_f3']}ms start={u['countdown_start_ist']} "
                    f"deadline={u['deadline_ist']} span={u['deadline_minus_start_ms']}ms "
                    f"f6_count={u['spawn_offsets_f6']['count']}"
                )
                if u["spawn_offsets_f6"]["count"]:
                    notes.append(f"    f2047.f8.f6 FULL offsets: {u['spawn_offsets_f6']['values']}")

        notes.append(
            f"  Self UID {self.my_uid} in seats? "
            f"{'YES ' + self.seat_label(self.my_uid) if self.my_uid in self.uid_to_seat else 'NO (listener/audience)'}"
        )
        return notes

    def _check_rev(self, rev: Any, source: str) -> Optional[str]:
        if not isinstance(rev, int):
            return None
        msg = None
        if self.last_rev is not None and rev > self.last_rev + 1:
            gap = {"prev_rev": self.last_rev, "got_rev": rev, "skipped": rev - self.last_rev - 1, "source": source}
            self.rev_gaps.append(gap)
            msg = f"  [REV GAP!] {self.last_rev} -> {rev} (skipped {rev - self.last_rev - 1} hidden state update(s))"
        if self.last_rev is None or rev > self.last_rev:
            self.last_rev = rev
        return msg

    def apply_state_push(self, body: PbFields, rel_s: float, ts_ist: str) -> List[str]:
        notes: List[str] = []
        ev = pb_get_first(body, 2)
        if not isinstance(ev, list):
            return ["[UNMAPPED svc=1001 cmd=2] missing f2"]
        etype = pb_get_first(ev, 1)
        rev = pb_get_first(ev, 2)
        gap_note = self._check_rev(rev, f"1001:2/f1={etype}")

        if etype == 1:
            uid = pb_get_first(ev, 3)
            uinfo = pb_get_first(ev, 17)
            name = pb_get_first(uinfo, 2) if isinstance(uinfo, list) else None
            f17_f3 = pb_get_first(uinfo, 3) if isinstance(uinfo, list) else None
            online = pb_get_first(uinfo, 4) if isinstance(uinfo, list) else None
            extra = pb_extra_fields(uinfo, {1, 2, 3, 4}) if isinstance(uinfo, list) else {}
            if isinstance(uid, int) and isinstance(name, str):
                self.users_seen[uid] = name
            if isinstance(online, int):
                self.online_count = online
            self_tag = " [SELF!]" if uid == self.my_uid else ""
            f3_txt = f" f17.f3={f17_f3}" if f17_f3 is not None else ""
            ex_txt = f" extra={extra}" if extra else ""
            notes.append(f"[EVENT: JOIN] rev={rev} uid={uid} name={name!r} online={online}{f3_txt}{ex_txt}{self_tag}")

        elif etype == 2:
            f4 = pb_get_first(ev, 4)
            uid = pb_get_first(f4, 1) if isinstance(f4, list) else None
            host_ref = pb_get_first(f4, 2) if isinstance(f4, list) else None
            online = pb_get_first(f4, 3) if isinstance(f4, list) else None
            if isinstance(online, int):
                self.online_count = online
            notes.append(
                f"[EVENT: LEAVE] rev={rev} uid={uid} {self.name_label(uid)} "
                f"pos={self.seat_label(uid)} host_ref={host_ref} online={online}"
            )

        elif etype == 3:
            f5 = pb_get_first(ev, 5)
            f5_j = pb_to_jsonable(f5) if isinstance(f5, list) else f5
            notes.append(f"[EVENT: SEAT_UPDATE_3(?)] rev={rev} f5={json.dumps(f5_j, ensure_ascii=False)}")

        elif etype == 2053:
            f2052 = pb_get_first(ev, 2052)
            if isinstance(f2052, list):
                ev_uuid = pb_get_first(f2052, 3)
                rec = {
                    "ts_ist": ts_ist,
                    "rel_s": round(rel_s, 3),
                    "rev": rev,
                    "countdown_s_f1": pb_get_first(f2052, 1),
                    "duration_ms_f2": pb_get_first(f2052, 2),
                    "uuid_f3": ev_uuid,
                    "extra_fields": pb_extra_fields(f2052, {1, 2, 3}),
                    "matches_snapshot_f8": (
                        self.snapshot_f2047_f8 is not None
                        and self.snapshot_f2047_f8.get("uuid_f2") == ev_uuid
                    ),
                }
                self.live_countdowns_2053.append(rec)
                if isinstance(ev_uuid, str):
                    self.countdown_by_uuid[ev_uuid] = rec
                notes.append(
                    f"[EVENT: RAIN_COUNTDOWN (2053)!] rev={rev} uuid={ev_uuid} "
                    f"countdown_s={rec['countdown_s_f1']} duration_ms={rec['duration_ms_f2']} "
                    f"matches_snapshot_f8={rec['matches_snapshot_f8']} extra={rec['extra_fields']}"
                )
            else:
                notes.append(f"[EVENT: RAIN_COUNTDOWN (2053)] rev={rev} raw={pb_to_jsonable(ev)}")

        elif etype == 28:
            f29 = pb_get_first(ev, 29)
            if isinstance(f29, list):
                ev_uuid = pb_get_first(f29, 1)
                vals = extract_packed_from_node(f29, 2002)
                seq_stats = analyze_int_sequence(vals)
                cd = self.countdown_by_uuid.get(ev_uuid) if isinstance(ev_uuid, str) else None
                dt_from_cd = round(rel_s - cd["rel_s"], 3) if cd else None
                snap_f8_match = None
                if self.snapshot_f2047_f8 and self.snapshot_f2047_f8.get("uuid_f2") == ev_uuid:
                    snap_vals = self.snapshot_f2047_f8["spawn_offsets_f6"]["values"]
                    snap_f8_match = (vals == snap_vals)
                rec = {
                    "ts_ist": ts_ist,
                    "rel_s": round(rel_s, 3),
                    "rev": rev,
                    "uuid_f1": ev_uuid,
                    "f2_unknown": pb_get_first(f29, 2),
                    "f3_unknown": pb_get_first(f29, 3),
                    "sender_uid_f5": pb_get_first(f29, 5),
                    "f6_unknown": pb_get_first(f29, 6),
                    "count_f7": pb_get_first(f29, 7),
                    "f2001_unknown": pb_get_first(f29, 2001),
                    "spawn_offsets_f2002": seq_stats,
                    "delta_from_2053_s": dt_from_cd,
                    "exact_match_snapshot_f8_offsets": snap_f8_match,
                    "extra_fields": pb_extra_fields(f29, {1, 2, 3, 5, 6, 7, 2001, 2002}),
                }
                self.live_drop_starts_28.append(rec)
                notes.append(
                    f"[EVENT: RAIN_DROP_START (28)!] rev={rev} uuid={ev_uuid} "
                    f"sender={rec['sender_uid_f5']} f2={rec['f2_unknown']} f3={rec['f3_unknown']} "
                    f"f6={rec['f6_unknown']} count_f7={rec['count_f7']} f2001={rec['f2001_unknown']} "
                    f"dt_from_2053={dt_from_cd}s matches_snap_f8={snap_f8_match}"
                )
                notes.append(f"  f29.f2002 FULL ({seq_stats['count']}): {seq_stats['values']}")
            else:
                notes.append(f"[EVENT: RAIN_DROP_START (28)] rev={rev} raw={pb_to_jsonable(ev)}")

        elif etype == 49:
            f49 = pb_get_first(ev, 49)
            rows: List[Dict[str, Any]] = []
            if isinstance(f49, list):
                for kind, item in pb_get_all(f49, 1):
                    if kind == "msg":
                        rows.append({
                            "uid": pb_get_first(item, 1),
                            "score": pb_get_first(item, 2),
                            "rank": pb_get_first(item, 3),
                        })
            rec = {"ts_ist": ts_ist, "rel_s": round(rel_s, 3), "rev": rev, "top": rows}
            self.leaderboards_1001_2_49.append(rec)
            notes.append(f"[EVENT: LEADERBOARD_TOP3 (49)] rev={rev} top={rows}")

        elif etype == 51:
            notes.append(f"[EVENT: STATE_EVENT_51(?)] rev={rev}")

        elif etype == 2070:
            f2070 = pb_get_first(ev, 2070)
            f2070_j = pb_to_jsonable(f2070) if isinstance(f2070, list) else f2070
            notes.append(f"[EVENT: MEMBER_UPDATE_2070(?)] rev={rev} body={json.dumps(f2070_j, ensure_ascii=False)}")

        else:
            key = str(etype)
            self.unmapped_state_counts[key] += 1
            ev_j = pb_to_jsonable(ev)
            if len(self.unmapped_state_samples[key]) < UNMAPPED_SAMPLES_PER_KEY:
                self.unmapped_state_samples[key].append({"ts_ist": ts_ist, "rel_s": round(rel_s, 3), "rev": rev, "body": ev_j})
            notes.append(f"[EVENT: NEW_UNMAPPED_STATE f1={etype}] rev={rev} fields={json.dumps(ev_j, ensure_ascii=False)}")

        if gap_note:
            notes.append(gap_note)
        return notes

    def apply_msg_push(self, body: PbFields, rel_s: float, ts_ist: str) -> List[str]:
        m = pb_get_first(body, 1)
        if not isinstance(m, list):
            return ["[UNMAPPED svc=1001 cmd=1] missing f1"]
        uid = pb_get_first(m, 1)
        cat = pb_get_first(m, 2)
        subtype = pb_get_first(m, 3)
        f5_kind = next((k for fn, k, _ in m if fn == 5), None)
        f5_val = pb_get_first(m, 5)
        ts_ms = pb_get_first(m, 6)
        f7_val = pb_get_first(m, 7)
        action_code = pb_get_first(m, 11)
        f15 = pb_get_first(m, 15)
        f15_j = pb_to_jsonable(f15) if isinstance(f15, list) else f15
        ts_txt = fmt_epoch_hint(ts_ms) if isinstance(ts_ms, int) else ""

        if cat == 1 and subtype == 13 and f5_kind == "json" and isinstance(f5_val, dict):
            parsed = f5_val["parsed"]
            raw_data = parsed.get("raw_data", {}) if isinstance(parsed, dict) else {}
            face_id = raw_data.get("face_id") if isinstance(raw_data, dict) else None
            return [
                f"[MSG: EMOJI] uid={uid} {self.name_label(uid)} pos={self.seat_label(uid)} "
                f"face_id={face_id} f11={action_code} f15={f15_j} {ts_txt}"
            ]
        if cat == 1 and subtype is None:
            meta = f" f5={f5_val['parsed']}" if (f5_kind == "json" and isinstance(f5_val, dict)) else ""
            f15_txt = f" f15={f15_j}" if f15_j is not None else ""
            return [f"[MSG: CHAT_TEXT] uid={uid} pos={self.seat_label(uid)} text={f7_val!r}{meta}{f15_txt} {ts_txt}"]
        if cat == 1 and subtype == 7:
            return [f"[MSG: SYSTEM_RULES] uid={uid} {ts_txt}"]
        if cat == 1 and subtype == 25:
            return [f"[MSG: SYSTEM_AUDIO_NOTICE] uid={uid} text={f7_val!r} {ts_txt}"]
        if cat == 1 and subtype == 17:
            meta = f5_val["parsed"] if (f5_kind == "json" and isinstance(f5_val, dict)) else f5_val
            return [f"[MSG: FOLLOW_ALERT] f5={meta} {ts_txt}"]
        if cat == 2 and subtype == 34:
            return [f"[MSG: IMAGE_STATIC] uid={uid} pos={self.seat_label(uid)} url={f7_val!r} f11={action_code} {ts_txt}"]
        if cat == 10 and subtype == 35:
            return [f"[MSG: STICKER_GIF_WEBP] uid={uid} pos={self.seat_label(uid)} url={f7_val!r} f11={action_code} {ts_txt}"]
        if cat == 1 and subtype == 2002:
            return [f"[MSG: SHORT_NUM_2002(?)] uid={uid} pos={self.seat_label(uid)} val={f7_val!r} {ts_txt}"]
        if cat == 1 and subtype == 2005:
            meta = f5_val["parsed"] if (f5_kind == "json" and isinstance(f5_val, dict)) else f5_val
            return [f"[MSG: UNSUPPORTED_FALLBACK] f5={meta} text={f7_val!r} {ts_txt}"]

        key = f"cat={cat}:f3={subtype}:f11={action_code}"
        self.unmapped_msg_counts[key] += 1
        m_j = pb_to_jsonable(m)
        if len(self.unmapped_msg_samples[key]) < UNMAPPED_SAMPLES_PER_KEY:
            self.unmapped_msg_samples[key].append({"ts_ist": ts_ist, "rel_s": round(rel_s, 3), "body": m_j})
        return [
            f"[MSG: NEW_MSG_SUBTYPE {key}] uid={uid} pos={self.seat_label(uid)} "
            f"fields={json.dumps(m_j, ensure_ascii=False)}"
        ]

    def apply_gift_push(self, body: PbFields, rel_s: float, ts_ist: str) -> List[str]:
        g = pb_get_first(body, 3)
        if not isinstance(g, list):
            return ["[UNMAPPED svc=1001 cmd=3] missing f3"]
        f10_kind = next((k for fn, k, _ in g if fn == 10), None)
        f10_raw = pb_get_first(g, 10)
        f10_parsed = f10_raw["parsed"] if (f10_kind == "json" and isinstance(f10_raw, dict)) else f10_raw

        alerts: List[str] = []
        if isinstance(f10_parsed, dict):
            new_keys = sorted(set(f10_parsed.keys()) - KNOWN_GIFT_F10_KEYS)
            if new_keys:
                alerts.append(f"NEW_F10_KEYS={new_keys}")
            if f10_parsed.get("loot_gift_return_list"):
                alerts.append(f"LOOT_RETURN={f10_parsed['loot_gift_return_list']}")
            if f10_parsed.get("return_type_list"):
                alerts.append(f"RETURN_TYPES={f10_parsed['return_type_list']}")
            if f10_parsed.get("fuel_hit_total"):
                alerts.append(f"FUEL_HIT_TOTAL={f10_parsed['fuel_hit_total']}")

        rec = {
            "ts_ist": ts_ist,
            "rel_s": round(rel_s, 3),
            "sender_uid_f1": pb_get_first(g, 1),
            "receiver_uid_f2": pb_get_first(g, 2),
            "f3": pb_get_first(g, 3),
            "count_f4": pb_get_first(g, 4),
            "text_f6": pb_get_first(g, 6),
            "suffix_f7": pb_get_first(g, 7),
            "f10": f10_parsed,
            "f15": pb_get_first(g, 15),
            "f16": pb_get_first(g, 16),
            "f26": pb_get_first(g, 26),
            "f39": pb_to_jsonable(pb_get_first(g, 39)) if isinstance(pb_get_first(g, 39), list) else pb_get_first(g, 39),
            "icon_f42": pb_get_first(g, 42),
            "extra_fields": pb_extra_fields(g, {1, 2, 3, 4, 6, 7, 10, 15, 16, 26, 39, 42}),
            "alerts": alerts,
        }
        self.gifts_1001_3.append(rec)
        alert_txt = f" [INTERESTING: {', '.join(alerts)}]" if alerts else ""
        return [
            f"[GIFT 1001:3] {rec['sender_uid_f1']} -> {rec['receiver_uid_f2']} "
            f"count={rec['count_f4']} text={rec['text_f6']!r} suffix={rec['suffix_f7']!r}{alert_txt}"
        ]

    def apply_sync_poll_2_1(self, body: PbFields, rel_s: float, ts_ist: str) -> List[str]:
        self.sync_polls_2_1_count += 1
        cur_j = pb_to_jsonable(body)
        cur_uuids = extract_uuids(cur_j)
        new_uuids = sorted(cur_uuids - self.prev_sync_2_1_uuids)
        notes: List[str] = []

        if self.prev_sync_2_1_json is None:
            notes.append(
                f"[SYNC 2:1 #{self.sync_polls_2_1_count}] initial keys={sorted(cur_j.keys())} uuids={sorted(cur_uuids)}"
            )
            self.sync_polls_2_1_diffs.append({
                "poll_no": self.sync_polls_2_1_count,
                "ts_ist": ts_ist,
                "rel_s": round(rel_s, 3),
                "initial_keys": sorted(cur_j.keys()),
                "new_uuids": new_uuids,
            })
        else:
            prev_keys = set(self.prev_sync_2_1_json.keys())
            cur_keys = set(cur_j.keys())
            added = sorted(cur_keys - prev_keys)
            removed = sorted(prev_keys - cur_keys)
            changed = sorted(k for k in (prev_keys & cur_keys) if cur_j[k] != self.prev_sync_2_1_json[k])
            if added or removed or changed or new_uuids:
                diff = {
                    "poll_no": self.sync_polls_2_1_count,
                    "ts_ist": ts_ist,
                    "rel_s": round(rel_s, 3),
                    "added_keys": added,
                    "removed_keys": removed,
                    "changed_keys": changed,
                    "new_uuids": new_uuids,
                }
                self.sync_polls_2_1_diffs.append(diff)
                notes.append(
                    f"[SYNC 2:1 #{self.sync_polls_2_1_count} DIFF] "
                    f"added={added} removed={removed} changed={changed} new_uuids={new_uuids}"
                )
            else:
                notes.append(f"[SYNC 2:1 #{self.sync_polls_2_1_count}] unchanged")

        self.prev_sync_2_1_json = cur_j
        self.prev_sync_2_1_uuids = cur_uuids
        return notes

    def apply_leaderboard_2_72(self, body: PbFields, rel_s: float, ts_ist: str) -> List[str]:
        f72 = pb_get_first(body, 72)
        rows: List[Dict[str, Any]] = []
        if isinstance(f72, list):
            for kind, item in pb_get_all(f72, 1):
                if kind == "msg":
                    rows.append({
                        "uid": pb_get_first(item, 1),
                        "score": pb_get_first(item, 2),
                        "rank": pb_get_first(item, 3),
                    })
        rec = {"ts_ist": ts_ist, "rel_s": round(rel_s, 3), "top": rows}
        self.leaderboards_2_72.append(rec)
        return [f"[LEADERBOARD 2:72] top={rows}"]

    def apply_uid_page_2_81(self, body: PbFields, rel_s: float, ts_ist: str) -> List[str]:
        f81 = pb_get_first(body, 81)
        uids = extract_packed_from_node(f81, 1) if isinstance(f81, list) else []
        rec = {"ts_ist": ts_ist, "rel_s": round(rel_s, 3), "count": len(uids), "uids": uids}
        self.member_pages_2_81.append(rec)
        return [f"[UID_PAGE 2:81(?)] count={len(uids)} uids={uids}"]

    def apply_rain_claim_2_41(self, body: PbFields, rel_s: float, ts_ist: str) -> List[str]:
        f41 = pb_get_first(body, 41)
        rec = {
            "ts_ist": ts_ist,
            "rel_s": round(rel_s, 3),
            "body": pb_to_jsonable(f41) if isinstance(f41, list) else f41,
        }
        self.rain_claims_observed_2_41.append(rec)
        return [f"[RAIN_CLAIM 2:41 OBSERVED] {json.dumps(rec['body'], ensure_ascii=False)}"]


# ==============================================================================
# ASYNC KCP-OVER-UDP CLIENT & LOSSLESS INSPECTOR
# ==============================================================================
class WePlayPublicRoomClient(asyncio.DatagramProtocol):
    def __init__(
        self,
        host: str,
        port: int,
        room_id: int,
        log_path: str,
        events_path: str,
        summary_path: str,
        password: Optional[str] = None,
        verbose_console: bool = True,
        strict_kcp: bool = True,
        hb_f14_room: bool = False,
        startup_2086: bool = False,
        poll_2_1_sec: float = 0.0,
        room_init: bool = False,
        abort_on_join_fail: bool = True,
        stop_on_una_reset: bool = False,
        raw_hex_all: bool = False,
        auto_red_packet_rooms: bool = False,
    ):
        self.host = host
        self.port = port
        self.room_id = room_id
        self.password = password
        self.log_path = log_path
        self.events_path = events_path
        self.summary_path = summary_path
        self.verbose_console = verbose_console
        self.strict_kcp = strict_kcp
        self.hb_f14_room = hb_f14_room
        self.startup_2086 = startup_2086
        self.poll_2_1_sec = poll_2_1_sec
        self.room_init = room_init
        self.abort_on_join_fail = abort_on_join_fail
        self.stop_on_una_reset = stop_on_una_reset
        self.raw_hex_all = raw_hex_all
        self.auto_red_packet_rooms = auto_red_packet_rooms
        self.auto_seen_room_ids: Set[int] = set()
        self.auto_pending_room_ids: Set[int] = set()
        self.auto_current_room_id: Optional[int] = None

        self.log_fp = open(log_path, "w", encoding="utf-8", buffering=1)
        self.events_fp = open(events_path, "w", encoding="utf-8", buffering=1)

        self.conv = random.randint(0x10000000, 0xFEFFFFFF)
        self.t0 = time.monotonic()
        self.snd_nxt = 0
        self.rcv_nxt = 0
        self.rcv_initialized = False
        self.rcv_buf: Dict[int, Tuple[int, bytes]] = {}
        self.gap_first_seen: Optional[float] = None
        self.last_gap_warn: float = 0.0
        self.seq = 1
        self.pkt_no = 0
        self.transport: Optional[asyncio.DatagramTransport] = None

        self.unacked: Dict[int, Dict[str, Any]] = {}
        self.pending_req_meta: Dict[int, Dict[str, Any]] = {}
        self.frag_buf = bytearray()
        self.frag_in_progress = False
        self.app_stream_buf = bytearray()
        self.legacy_recv_seen: Set[int] = set()

        self.auth_ok = asyncio.Event()
        self.join_ok = asyncio.Event()
        self.stop_event = asyncio.Event()
        self.exit_reason = "running"

        self.last_rx_mono = self.t0
        self.last_app_rx_mono = self.t0
        self.last_rx_info = "none"
        self.last_app_rx_info = "none"
        self.last_server_una = 0
        self.max_server_una = 0
        self.prev_server_una: Optional[int] = None
        self.last_server_wnd = 0
        self.stall_warned_for_rx: float = -1.0
        self.app_stall_warned_for_rx: float = -1.0

        self.room_state = RoomStateTracker(MY_UID)
        self.cap_report = inspect_capabilities(ROOM_CAPABILITIES_BYTES)

        self.stats: Dict[str, Any] = {
            "udp_tx_datagrams": 0,
            "udp_tx_bytes": 0,
            "udp_rx_datagrams": 0,
            "udp_rx_bytes": 0,
            "kcp_rx_push": 0,
            "kcp_rx_ack": 0,
            "kcp_rx_wask": 0,
            "kcp_rx_wins": 0,
            "kcp_tx_ack": 0,
            "kcp_tx_retx": 0,
            "kcp_dup_sn": 0,
            "kcp_ooo_sn": 0,
            "kcp_conv_mismatch": 0,
            "unknown_udp_chunks": 0,
            "frame_anomalies": 0,
            "una_resets": [],
            "retx_giveups": [],
            "decompression_failures": [],
            "rtt_ms_hb": [],
            "rtt_ms_all": [],
            "catalog": {},
            "state_event_counts": collections.Counter(),
            "msg_subtype_counts": collections.Counter(),
            "errors": [],
        }

    def ts_str(self) -> str:
        return datetime.datetime.now(IST).strftime("%H:%M:%S.%f")[:-3]

    def rel_s(self) -> float:
        return time.monotonic() - self.t0

    def now_ms(self) -> int:
        return int((time.monotonic() - self.t0) * 1000) & 0xFFFFFFFF

    def emit(self, text: str, force_console: bool = False) -> None:
        if force_console or self.verbose_console:
            print(text, flush=True)
        if not self.log_fp.closed:
            self.log_fp.write(text + "\n")
            self.log_fp.flush()

    def emit_kcp(self, text: str) -> None:
        if LOG_KCP_PACKETS:
            self.emit(text)

    def write_event(self, payload: Dict[str, Any]) -> None:
        if self.events_fp.closed:
            return
        payload.setdefault("ts_ist", self.ts_str())
        payload.setdefault("rel_s", round(self.rel_s(), 3))
        self.events_fp.write(json.dumps(payload, ensure_ascii=False, default=str) + "\n")
        self.events_fp.flush()

    def request_stop(self, reason: str) -> None:
        if not self.stop_event.is_set():
            self.exit_reason = reason
            self.stop_event.set()

    def _record_catalog(
        self,
        direction: str,
        svc: Any,
        cmd: Any,
        code: Any,
        comp: str,
        hdr_fields: PbFields,
        body_fields: PbFields,
    ) -> bool:
        key = f"{svc}:{cmd}"
        is_new = key not in self.stats["catalog"]
        entry = self.stats["catalog"].setdefault(
            key,
            {
                "label": KNOWN_SVC_CMD.get((svc, cmd), "NEW_DISCOVERED"),
                "directions": set(),
                "count": 0,
                "codes": set(),
                "compressions": set(),
                "hdr_field_nums": set(),
                "body_top_field_nums": set(),
            },
        )
        entry["directions"].add(direction)
        entry["count"] += 1
        if code is not None:
            entry["codes"].add(code)
        if comp:
            entry["compressions"].add(comp)
        for fn, _, _ in hdr_fields:
            if fn > 0:
                entry["hdr_field_nums"].add(fn)
        for fn, _, _ in body_fields:
            if fn > 0:
                entry["body_top_field_nums"].add(fn)
        return is_new

    def _sendto(self, data: bytes) -> None:
        if self.transport and not self.transport.is_closing():
            self.transport.sendto(data)
            self.stats["udp_tx_datagrams"] += 1
            self.stats["udp_tx_bytes"] += len(data)

    def _pack_kcp(self, cmd: int, sn: int, una: int, ts: int, data: bytes = b"", frg: int = 0) -> bytes:
        return struct.pack("<IBBHIIII", self.conv, cmd, frg, KCP_WND, ts, sn, una, len(data)) + data

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore
        self.emit(
            f"[+] [{self.ts_str()}] UDP socket opened -> {self.host}:{self.port} (conv=0x{self.conv:08X})",
            force_console=True,
        )
        self.emit(
            f"[+] Room={self.room_id} password_supplied={self.password is not None} "
            f"strict_kcp={self.strict_kcp} hb_f14_room={self.hb_f14_room} "
            f"startup_2086={self.startup_2086} poll_2_1_sec={self.poll_2_1_sec} room_init={self.room_init}",
            force_console=True,
        )
        self.emit(
            f"[+] Logs: {self.log_path} | {self.events_path} | {self.summary_path}",
            force_console=True,
        )
        self.emit(
            f"[+] ROOM_CAPABILITIES_BYTES: {self.cap_report['total_bytes']}B -> "
            f"f6={self.cap_report['f6']} f11={self.cap_report['f11']} f16={self.cap_report['f16']} "
            f"f15_entries={self.cap_report['f15_count']} (with_ver={self.cap_report['f15_with_ver']})",
            force_console=True,
        )

    def error_received(self, exc: Exception) -> None:
        msg = f"[!] [{self.ts_str()}] (+{self.rel_s():.3f}s) SOCKET ERROR_RECEIVED: {exc!r}"
        self.stats["errors"].append(msg)
        self.emit(msg, force_console=True)
        self.write_event({"kind": "socket_error", "error": repr(exc)})

    def connection_lost(self, exc: Optional[Exception]) -> None:
        msg = f"[*] [{self.ts_str()}] (+{self.rel_s():.3f}s) CONNECTION_LOST exc={exc!r}"
        self.emit(msg, force_console=True)
        self.write_event({"kind": "connection_lost", "error": repr(exc) if exc else None})

    def send_app_request(
        self,
        svc: int,
        cmd: int,
        body_pb: bytes,
        include_f18: bool = True,
        f14_val: Optional[int] = None,
        quiet: bool = False,
        max_repeat_show: int = 0,
    ) -> int:
        seq = self.seq
        self.seq += 1
        hdr_pb = build_weplay_header(MY_UID, svc, cmd, seq, include_f18=include_f18, f14_val=f14_val)
        frame = wrap_weplay_frame(hdr_pb, body_pb)
        sn = self.snd_nxt
        self.snd_nxt += 1
        now = time.monotonic()

        pkt = self._pack_kcp(KCP_CMD_PUSH, sn, self.rcv_nxt, self.now_ms(), frame)
        self.unacked[sn] = {
            "frame": frame,
            "first_sent": now,
            "last_sent": now,
            "retries": 0,
            "svc": svc,
            "cmd": cmd,
            "seq": seq,
        }
        self.pending_req_meta[seq] = {"svc": svc, "cmd": cmd, "sn": sn, "sent_mono": now}
        self._sendto(pkt)

        hdr_fields = decode_pb_rich(hdr_pb)
        body_fields = decode_pb_rich(body_pb)
        self._record_catalog("REQ", svc, cmd, None, "", hdr_fields, body_fields)

        self.pkt_no += 1
        label = KNOWN_SVC_CMD.get((svc, cmd), "REQ")
        log_entry = (
            f"\n━━ #{self.pkt_no} [{self.ts_str()}] (+{self.rel_s():.3f}s) >>> REQ [{label}] "
            f"svc={svc} cmd={cmd} seq={seq} sn={sn} una={self.rcv_nxt} f14={f14_val} ({len(frame)}B)\n"
            f"HDR:\n{format_pb_rich(hdr_fields, redact_secrets=True)}\n"
            f"BODY:\n{format_pb_rich(body_fields, redact_secrets=True, max_repeat_show=max_repeat_show)}"
        )
        self.emit(log_entry, force_console=not quiet)

        ev: Dict[str, Any] = {
            "kind": "app_req",
            "pkt_no": self.pkt_no,
            "label": label,
            "svc": svc,
            "cmd": cmd,
            "seq": seq,
            "sn": sn,
            "una_sent": self.rcv_nxt,
            "frame_len": len(frame),
            "hdr": pb_to_jsonable(hdr_fields, redact_secrets=True),
            "body": pb_to_jsonable(body_fields, redact_secrets=True),
        }
        if self.raw_hex_all or (svc, cmd) == (2, 4):
            ev["raw_frame_hex"] = frame.hex().upper()
        self.write_event(ev)
        return seq

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        try:
            self._handle_kcp_datagram(data, addr)
        except Exception as exc:
            tb = traceback.format_exc()
            self.stats["errors"].append(repr(exc))
            self.emit(
                f"\n[!] [{self.ts_str()}] (+{self.rel_s():.3f}s) RX EXCEPTION: {exc}\n{tb}",
                force_console=True,
            )
            self.write_event({"kind": "rx_exception", "error": repr(exc), "traceback": tb})

    def _handle_kcp_datagram(self, data: bytes, addr: Tuple[str, int]) -> None:
        self.last_rx_mono = time.monotonic()
        self.stats["udp_rx_datagrams"] += 1
        self.stats["udp_rx_bytes"] += len(data)

        pos = 0
        acks_to_send = bytearray()
        end_all = len(data)

        while pos + 24 <= end_all:
            conv, cmd, frg, wnd, ts, sn, una, klen = struct.unpack_from("<IBBHIIII", data, pos)
            seg_end = pos + 24 + klen
            if cmd not in KCP_CMD_NAMES or seg_end > end_all:
                self.stats["unknown_udp_chunks"] += 1
                raw_snip = data[pos : min(end_all, pos + 256)].hex(" ").upper()
                self.emit(
                    f"[RAW/UNKNOWN UDP] (+{self.rel_s():.3f}s) offset={pos} rem={end_all - pos}B "
                    f"parsed=(conv=0x{conv:08X} cmd={cmd} klen={klen}) hex={raw_snip}",
                    force_console=True,
                )
                self.write_event({"kind": "unknown_udp", "offset": pos, "rem": end_all - pos, "hex": raw_snip})
                pos = end_all
                break

            seg_data = data[pos + 24 : seg_end]
            pos = seg_end

            if conv != self.conv:
                self.stats["kcp_conv_mismatch"] += 1
                self.emit(
                    f"[KCP CONV MISMATCH] (+{self.rel_s():.3f}s) got=0x{conv:08X} expected=0x{self.conv:08X} "
                    f"cmd={KCP_CMD_NAMES[cmd]} sn={sn} una={una} klen={klen}",
                    force_console=True,
                )
                continue

            # Track actual latest una (not max) and detect >0 -> 0 resets immediately
            if self.prev_server_una is not None and self.prev_server_una > 0 and una == 0:
                reset_rec = {
                    "ts_ist": self.ts_str(),
                    "rel_s": round(self.rel_s(), 3),
                    "cmd": KCP_CMD_NAMES[cmd],
                    "sn": sn,
                    "prev_una": self.prev_server_una,
                    "new_una": una,
                    "wnd": wnd,
                }
                self.stats["una_resets"].append(reset_rec)
                self.emit(
                    f"\n[KCP UNA RESET!] (+{self.rel_s():.3f}s) {KCP_CMD_NAMES[cmd]} sn={sn} "
                    f"una dropped {self.prev_server_una} -> 0 (gateway ACKed, app session likely dropped)",
                    force_console=True,
                )
                self.write_event({"kind": "kcp_una_reset", **reset_rec})
                if self.stop_on_una_reset:
                    self.request_stop("una_reset_detected")

            self.prev_server_una = una
            self.last_server_una = una
            if una > self.max_server_una:
                self.max_server_una = una
            self.last_server_wnd = wnd
            self._ack_up_to(una)

            if cmd == KCP_CMD_ACK:
                self.stats["kcp_rx_ack"] += 1
                rtt_ms = self._pop_unacked(sn)
                rtt_txt = f" rtt={rtt_ms:.1f}ms" if rtt_ms is not None else ""
                self.emit_kcp(
                    f"[KCP RX ACK ] (+{self.rel_s():.3f}s) sn={sn} una={una} wnd={wnd}{rtt_txt}"
                )
            elif cmd == KCP_CMD_WASK:
                self.stats["kcp_rx_wask"] += 1
                self.emit(f"[KCP RX WASK] (+{self.rel_s():.3f}s) replying WINS wnd={KCP_WND}", force_console=True)
                acks_to_send.extend(self._pack_kcp(KCP_CMD_WINS, 0, self.rcv_nxt, ts))
            elif cmd == KCP_CMD_WINS:
                self.stats["kcp_rx_wins"] += 1
                self.emit_kcp(f"[KCP RX WINS] (+{self.rel_s():.3f}s) server_wnd={wnd}")
            elif cmd == KCP_CMD_PUSH:
                self.stats["kcp_rx_push"] += 1
                if self.strict_kcp:
                    if not self.rcv_initialized:
                        self.rcv_initialized = True
                        if sn != 0:
                            self.emit(f"[KCP INIT] server first PUSH sn={sn}; setting rcv_nxt={sn}", force_console=True)
                            self.rcv_nxt = sn

                    if sn < self.rcv_nxt or sn in self.rcv_buf:
                        self.stats["kcp_dup_sn"] += 1
                        self.emit_kcp(
                            f"[KCP RX DUP ] (+{self.rel_s():.3f}s) sn={sn} rcv_nxt={self.rcv_nxt} frg={frg} klen={klen}"
                        )
                    else:
                        self.rcv_buf[sn] = (frg, seg_data)
                        if sn > self.rcv_nxt:
                            self.stats["kcp_ooo_sn"] += 1
                            if self.gap_first_seen is None:
                                self.gap_first_seen = time.monotonic()
                            self.emit(
                                f"[KCP OOO/GAP] (+{self.rel_s():.3f}s) got sn={sn} while waiting rcv_nxt={self.rcv_nxt} "
                                f"frg={frg} klen={klen} buffered={sorted(self.rcv_buf.keys())}",
                                force_console=True,
                            )
                        else:
                            self.emit_kcp(
                                f"[KCP RX PUSH] (+{self.rel_s():.3f}s) sn={sn} una={una} frg={frg} wnd={wnd} klen={klen}"
                            )
                        while self.rcv_nxt in self.rcv_buf:
                            cur_sn = self.rcv_nxt
                            cur_frg, cur_data = self.rcv_buf.pop(cur_sn)
                            self.rcv_nxt += 1
                            self._on_kcp_segment(cur_sn, cur_frg, cur_data, ts, addr)
                        if not self.rcv_buf:
                            self.gap_first_seen = None

                    acks_to_send.extend(self._pack_kcp(KCP_CMD_ACK, sn, self.rcv_nxt, ts))
                    self.stats["kcp_tx_ack"] += 1
                else:
                    if sn >= self.rcv_nxt:
                        self.rcv_nxt = sn + 1
                    acks_to_send.extend(self._pack_kcp(KCP_CMD_ACK, sn, self.rcv_nxt, ts))
                    self.stats["kcp_tx_ack"] += 1
                    if sn not in self.legacy_recv_seen:
                        self.legacy_recv_seen.add(sn)
                        self._on_kcp_segment(sn, frg, seg_data, ts, addr)

        if pos < end_all:
            rem_hex = data[pos:].hex(" ").upper()
            self.stats["unknown_udp_chunks"] += 1
            self.emit(
                f"[UDP TRAILING BYTES] (+{self.rel_s():.3f}s) len={end_all - pos}B hex={rem_hex}",
                force_console=True,
            )

        if acks_to_send:
            chunk_size = 24 * 40
            for i in range(0, len(acks_to_send), chunk_size):
                self._sendto(bytes(acks_to_send[i : i + chunk_size]))

    def _pop_unacked(self, sn: int) -> Optional[float]:
        info = self.unacked.pop(sn, None)
        if not info:
            return None
        return (time.monotonic() - info["first_sent"]) * 1000.0

    def _ack_up_to(self, una: int) -> None:
        for k in [s for s in self.unacked if s < una]:
            self.unacked.pop(k, None)

    def _on_kcp_segment(self, sn: int, frg: int, seg_data: bytes, ts: int, addr: Tuple[str, int]) -> None:
        if frg > 0:
            self.frag_in_progress = True
            self.frag_buf.extend(seg_data)
            self.emit_kcp(f"[KCP FRAG] sn={sn} frg={frg} chunk={len(seg_data)}B acc={len(self.frag_buf)}B")
            return
        if self.frag_in_progress:
            self.frag_buf.extend(seg_data)
            full = bytes(self.frag_buf)
            self.frag_buf.clear()
            self.frag_in_progress = False
            self.emit_kcp(f"[KCP FRAG DONE] sn={sn} total={len(full)}B")
        else:
            full = seg_data

        self.app_stream_buf.extend(full)
        self._drain_weplay_frames(sn, ts, addr)

    def _drain_weplay_frames(self, sn: int, ts: int, addr: Tuple[str, int]) -> None:
        while len(self.app_stream_buf) >= 4:
            total_inner = struct.unpack_from("<I", self.app_stream_buf, 0)[0]
            if total_inner < 8 or total_inner > 16 * 1024 * 1024:
                self.stats["frame_anomalies"] += 1
                self.emit(
                    f"[FRAME ERROR] bad total_inner={total_inner} buf={len(self.app_stream_buf)}B "
                    f"head={bytes(self.app_stream_buf[:64]).hex(' ').upper()}",
                    force_console=True,
                )
                self.app_stream_buf.clear()
                break
            frame_end = 4 + total_inner
            if len(self.app_stream_buf) < frame_end:
                break
            hdr_len = struct.unpack_from("<I", self.app_stream_buf, 4)[0]
            hdr_start = 8
            hdr_end = hdr_start + hdr_len
            if hdr_end + 4 > frame_end:
                self.stats["frame_anomalies"] += 1
                raw_bad = bytes(self.app_stream_buf[:frame_end]).hex(" ").upper()
                self.emit(
                    f"[FRAME ERROR] bad hdr_len={hdr_len} vs total_inner={total_inner} hex={raw_bad[:256]}",
                    force_console=True,
                )
                del self.app_stream_buf[:frame_end]
                continue
            body_len = struct.unpack_from("<I", self.app_stream_buf, hdr_end)[0]
            body_start = hdr_end + 4
            body_end = body_start + body_len
            trailing = b""
            if body_end > frame_end:
                self.stats["frame_anomalies"] += 1
                self.emit(
                    f"[FRAME WARN] body_len={body_len} exceeds frame_end ({body_end} > {frame_end})",
                    force_console=True,
                )
                body_end = frame_end
            elif body_end < frame_end:
                trailing = bytes(self.app_stream_buf[body_end:frame_end])
                self.stats["frame_anomalies"] += 1
                self.emit(
                    f"[FRAME TRAILING] {len(trailing)}B after body: {trailing.hex(' ').upper()}",
                    force_console=True,
                )

            hdr_pb = bytes(self.app_stream_buf[hdr_start:hdr_end])
            body_pb = bytes(self.app_stream_buf[body_start:body_end])
            del self.app_stream_buf[:frame_end]
            self._handle_response(hdr_pb, body_pb, trailing, sn, ts, addr)

    def _handle_global_red_packet_banner(self, body_fields: PbFields, rel: float, ts_ist: str) -> List[str]:
        """Read the observed 1001:9 all_user_notify JSON and extract public voice-room rid."""
        f9 = pb_get_first(body_fields, 9)
        if not isinstance(f9, list):
            return ["global banner: missing decoded f9 message"]
        kind_raw = pb_get_first(f9, 1, "")
        payload_raw = pb_get_first(f9, 2, "")
        kind = kind_raw if isinstance(kind_raw, str) else str(kind_raw)
        if isinstance(payload_raw, dict) and isinstance(payload_raw.get("parsed"), dict):
            payload = payload_raw["parsed"]
        elif isinstance(payload_raw, str):
            try:
                payload = json.loads(payload_raw)
            except Exception as exc:
                return [f"global banner JSON parse failed: {exc}"]
        elif isinstance(payload_raw, dict) and isinstance(payload_raw.get("raw"), str):
            try:
                payload = json.loads(payload_raw["raw"])
            except Exception as exc:
                return [f"global banner JSON parse failed: {exc}"]
        else:
            return [f"global banner ignored: unsupported payload type={type(payload_raw).__name__}"]
        if kind != "all_user_notify":
            return [f"global banner ignored kind={kind!r}"]

        content = payload.get("content") or []
        text_parts = [str(x.get("text", "")) for x in content if isinstance(x, dict)]
        notice_text = " ".join(text_parts)
        deeplinks = [str(x.get("deeplink", "")) for x in content if isinstance(x, dict)]
        deeplinks += [str(payload.get("jump_url", ""))]
        if "red packet" not in notice_text.lower():
            return [f"global banner ignored (not red packet): {notice_text[:160]}"]

        room_id = None
        game_type = None
        for link in deeplinks:
            if "voice_room" not in link:
                continue
            try:
                q = parse_qs(urlparse(link.replace("&amp;", "&")).query)
                rid_values = q.get("rid", [])
                gt_values = q.get("game_type", [])
                if rid_values:
                    room_id = int(rid_values[0])
                    game_type = int(gt_values[0]) if gt_values else None
                    break
            except (TypeError, ValueError):
                continue
        if not room_id or game_type not in (None, 26):
            return [f"red packet banner found but no supported voice-room rid: {notice_text[:160]}"]

        notice_id = str(payload.get("notice_id", ""))
        rec = {
            "phase": "global_red_packet_banner",
            "room_id": room_id,
            "game_type": game_type,
            "notice_id": notice_id,
            "notice_text": notice_text,
            "trigger_uid": payload.get("trigger_uid"),
            "rel_s": round(rel, 3),
            "ts_ist": ts_ist,
        }
        self.write_event({"kind": "global_red_packet_room", **rec})
        if room_id in self.auto_seen_room_ids or room_id in self.auto_pending_room_ids:
            return [f"RED PACKET ROOM already seen/pending room={room_id}: {notice_text[:160]}"]

        self.auto_pending_room_ids.add(room_id)
        # Observed real-client sequence: svc=16/cmd=14 lookup, f14=rid,
        # body f14={f1:rid,f2:26}; join follows a successful lookup response.
        lookup_body = pb_bytes(14, pb_varint(1, room_id) + pb_varint(2, 26))
        self.send_app_request(svc=16, cmd=14, body_pb=lookup_body,
                              include_f18=True, f14_val=room_id, quiet=False)
        return [f"RED PACKET ROOM DETECTED room={room_id} text={notice_text[:160]}",
                f"[AUTO] Sent room lookup svc=16 cmd=14 for room={room_id}"]

    def _auto_join_lookup_response(self, hdr_f14: Any, body_fields: PbFields, code: Any) -> List[str]:
        if not self.auto_red_packet_rooms:
            return []
        room_id = hdr_f14 if isinstance(hdr_f14, int) else None
        if not room_id:
            f14 = pb_get_first(body_fields, 14)
            if isinstance(f14, list):
                nested = pb_get_first(f14, 1)
                if isinstance(nested, list):
                    value = pb_get_first(nested, 1)
                    room_id = value if isinstance(value, int) else None
        if not room_id:
            return ["[AUTO] Room lookup response had no room id"]
        self.auto_pending_room_ids.discard(room_id)
        if code != 200:
            return [f"[AUTO] Room lookup failed room={room_id} code={code}; not joining"]
        self.room_id = room_id
        self.auto_current_room_id = room_id
        self.auto_seen_room_ids.add(room_id)
        self.emit(f"[AUTO] Room lookup OK; joining announced red-packet room {room_id}", force_console=True)
        self.send_app_request(svc=2, cmd=4,
                              body_pb=build_public_room_join_body(password=self.password),
                              include_f18=True, f14_val=room_id, quiet=False,
                              max_repeat_show=0 if self.verbose_console else 6)
        return [f"[AUTO] Join request sent for room={room_id}"]

    def _handle_response(
        self,
        hdr_pb: bytes,
        body_pb: bytes,
        trailing: bytes,
        sn: int,
        ts: int,
        addr: Tuple[str, int],
    ) -> None:
        now_m = time.monotonic()
        rel = now_m - self.t0
        ts_ist = self.ts_str()
        self.last_app_rx_mono = now_m

        hdr_fields = decode_pb_rich(hdr_pb)
        svc = pb_get_first(hdr_fields, 2)
        cmd = pb_get_first(hdr_fields, 3)
        seq = pb_get_first(hdr_fields, 4)
        code = pb_get_first(hdr_fields, 5)
        msg = pb_get_first(hdr_fields, 6, "")
        f14 = pb_get_first(hdr_fields, 14)
        f16 = pb_get_first(hdr_fields, 16)

        eff_body, comp_note, decomp_failed = maybe_decompress_body(
            body_pb, hdr_f16=f16 if isinstance(f16, int) else None
        )
        if decomp_failed:
            self.stats["decompression_failures"].append({
                "ts_ist": ts_ist,
                "rel_s": round(rel, 3),
                "svc": svc,
                "cmd": cmd,
                "seq": seq,
                "sn": sn,
                "note": comp_note,
                "raw_body_hex": body_pb.hex().upper(),
            })

        body_fields = decode_pb_rich(eff_body) if not decomp_failed else []
        tag = "PUSH" if code is None else "RESP"
        label = KNOWN_SVC_CMD.get((svc, cmd), "NEW_DISCOVERED")
        is_new_cmd = self._record_catalog(tag, svc, cmd, code, comp_note, hdr_fields, body_fields)
        self.last_app_rx_info = f"{tag} svc={svc} cmd={cmd} seq={seq} sn={sn}"

        rtt_txt = ""
        if tag == "RESP" and isinstance(seq, int) and seq in self.pending_req_meta:
            meta = self.pending_req_meta.pop(seq)
            if meta["svc"] == svc and meta["cmd"] == cmd:
                rtt_ms = (now_m - meta["sent_mono"]) * 1000.0
                self.stats["rtt_ms_all"].append(round(rtt_ms, 2))
                if (svc, cmd) == (1, 2):
                    self.stats["rtt_ms_hb"].append(round(rtt_ms, 2))
                rtt_txt = f" rtt={rtt_ms:.1f}ms"

        semantic_notes: List[str] = []
        save_raw_hex = self.raw_hex_all or is_new_cmd or decomp_failed or bool(trailing)

        if not decomp_failed:
            if (svc, cmd) == (2, 4) and code == 200:
                save_raw_hex = True
                semantic_notes = self.room_state.apply_snapshot(body_fields)
            elif (svc, cmd) == (2, 1) and code == 200:
                save_raw_hex = True
                semantic_notes = self.room_state.apply_sync_poll_2_1(body_fields, rel, ts_ist)
            elif (svc, cmd) == (2, 72) and code == 200:
                semantic_notes = self.room_state.apply_leaderboard_2_72(body_fields, rel, ts_ist)
            elif (svc, cmd) == (2, 81) and code == 200:
                semantic_notes = self.room_state.apply_uid_page_2_81(body_fields, rel, ts_ist)
            elif (svc, cmd) == (2, 41):
                save_raw_hex = True
                semantic_notes = self.room_state.apply_rain_claim_2_41(body_fields, rel, ts_ist)
            elif (svc, cmd) == (1001, 2):
                ev_node = pb_get_first(body_fields, 2)
                ev_type = pb_get_first(ev_node, 1) if isinstance(ev_node, list) else None
                self.stats["state_event_counts"][str(ev_type)] += 1
                if ev_type not in (1, 2, 51):
                    save_raw_hex = True
                semantic_notes = self.room_state.apply_state_push(body_fields, rel, ts_ist)
            elif (svc, cmd) == (1001, 1):
                m_node = pb_get_first(body_fields, 1)
                subtype = pb_get_first(m_node, 3) if isinstance(m_node, list) else None
                self.stats["msg_subtype_counts"][str(subtype)] += 1
                if subtype not in (None, 7, 13, 17, 25, 34, 35, 2002, 2005):
                    save_raw_hex = True
                semantic_notes = self.room_state.apply_msg_push(body_fields, rel, ts_ist)
            elif (svc, cmd) == (1001, 3):
                save_raw_hex = True
                semantic_notes = self.room_state.apply_gift_push(body_fields, rel, ts_ist)
            elif (svc, cmd) == (1001, 9):
                save_raw_hex = True
                semantic_notes = self._handle_global_red_packet_banner(body_fields, rel, ts_ist)
            elif (svc, cmd) == (16, 14) and tag == "RESP":
                save_raw_hex = True
                semantic_notes = self._auto_join_lookup_response(f14, body_fields, code)

        is_hb = (svc == 1 and cmd == 2 and code == 200)
        is_sync = (svc == 2 and cmd == 1 and code == 200)
        self.pkt_no += 1
        comp_tag = f" [{comp_note}]" if comp_note else ""
        new_tag = " [NEW SVC/CMD!]" if is_new_cmd and label == "NEW_DISCOVERED" else ""
        sem_block = ("\nSUMMARY:\n  " + "\n  ".join(semantic_notes)) if semantic_notes else ""

        log_entry = (
            f"\n━━ #{self.pkt_no} [{ts_ist}] (+{rel:.3f}s) <<< {tag} [{label}]{new_tag} "
            f"svc={svc} cmd={cmd} seq={seq} sn={sn} code={code} ({msg}) room={f14}{rtt_txt}{comp_tag}"
            f"{sem_block}\n"
            f"HDR:\n{format_pb_rich(hdr_fields, redact_secrets=True)}\n"
            f"BODY:\n{format_pb_rich(body_fields, redact_secrets=True)}"
        )
        quiet_pkt = is_hb or is_sync
        self.emit(log_entry, force_console=(not quiet_pkt) or self.verbose_console)

        ev: Dict[str, Any] = {
            "kind": f"app_{tag.lower()}",
            "pkt_no": self.pkt_no,
            "label": label,
            "svc": svc,
            "cmd": cmd,
            "seq": seq,
            "sn": sn,
            "code": code,
            "msg": msg,
            "room": f14,
            "compression": comp_note,
            "hdr": pb_to_jsonable(hdr_fields, redact_secrets=True),
            "body": pb_to_jsonable(body_fields, redact_secrets=True),
            "semantic": semantic_notes,
        }
        if trailing:
            ev["trailing_hex"] = trailing.hex().upper()
        if save_raw_hex:
            ev["raw_hdr_hex"] = hdr_pb.hex().upper()
            ev["raw_body_hex"] = body_pb.hex().upper()
        self.write_event(ev)

        if svc == 2 and cmd == 4:
            if code == 200:
                self.emit(
                    f"\n[ROOM JOIN SUCCESS] Entered room {f14}! Listening (Ctrl+C to stop)...",
                    force_console=True,
                )
                self.join_ok.set()
            else:
                self.emit(
                    f"\n[ROOM JOIN FAILED] room={f14} code={code} msg={msg!r}",
                    force_console=True,
                )
                if self.abort_on_join_fail:
                    self.request_stop(f"join_failed_{code}_{msg}")

        if svc == 1 and cmd == 1 and code == 200:
            self.auth_ok.set()

    async def retransmit_loop(self) -> None:
        while True:
            await asyncio.sleep(0.25)
            now = time.monotonic()

            for sn, info in list(self.unacked.items()):
                retries = info["retries"]
                delay = min(RETX_INITIAL_SEC * (1.8 ** retries), RETX_MAX_SEC)
                if now - info["last_sent"] < delay:
                    continue
                if retries >= MAX_RETX_ATTEMPTS:
                    self.unacked.pop(sn, None)
                    giveup = {
                        "sn": sn,
                        "svc": info["svc"],
                        "cmd": info["cmd"],
                        "seq": info["seq"],
                        "retries": retries,
                        "age_s": round(now - info["first_sent"], 2),
                    }
                    self.stats["retx_giveups"].append(giveup)
                    self.emit(
                        f"[KCP RETX GIVEUP] (+{self.rel_s():.3f}s) sn={sn} svc={info['svc']} cmd={info['cmd']} "
                        f"seq={info['seq']} gave up after {retries} retries (age={giveup['age_s']}s)",
                        force_console=True,
                    )
                    continue

                pkt = self._pack_kcp(KCP_CMD_PUSH, sn, self.rcv_nxt, self.now_ms(), info["frame"])
                self._sendto(pkt)
                info["last_sent"] = now
                info["retries"] = retries + 1
                self.stats["kcp_tx_retx"] += 1
                self.emit_kcp(
                    f"[KCP TX RETX] (+{self.rel_s():.3f}s) sn={sn} svc={info['svc']} cmd={info['cmd']} "
                    f"seq={info['seq']} retry={info['retries']}/{MAX_RETX_ATTEMPTS} una={self.rcv_nxt}"
                )

            if self.rcv_buf and self.gap_first_seen is not None:
                gap_age = now - self.gap_first_seen
                if gap_age >= GAP_WARN_SEC and now - self.last_gap_warn >= GAP_WARN_SEC:
                    self.last_gap_warn = now
                    self.emit(
                        f"[KCP GAP STUCK] (+{self.rel_s():.3f}s) waiting for sn={self.rcv_nxt} for {gap_age:.1f}s "
                        f"| buffered={sorted(self.rcv_buf.keys())}",
                        force_console=True,
                    )

            # Separate UDP-level silence vs app-level silence (catches ACK-only una=0 dead sessions)
            udp_silence_s = now - self.last_rx_mono
            if udp_silence_s >= STALL_WARN_SEC and self.stall_warned_for_rx < self.last_rx_mono:
                self.stall_warned_for_rx = self.last_rx_mono
                self.emit(
                    f"\n[UDP STALL ALERT] (+{self.rel_s():.3f}s) No UDP RX at all for {udp_silence_s:.1f}s! "
                    f"last_rx={self.last_rx_info} snd_nxt={self.snd_nxt} last_una={self.last_server_una} "
                    f"max_una={self.max_server_una} rcv_nxt={self.rcv_nxt} rcv_buf={sorted(self.rcv_buf.keys())}",
                    force_console=True,
                )

            app_silence_s = now - self.last_app_rx_mono
            if app_silence_s >= STALL_WARN_SEC and self.app_stall_warned_for_rx < self.last_app_rx_mono:
                self.app_stall_warned_for_rx = self.last_app_rx_mono
                self.emit(
                    f"\n[APP STALL ALERT] (+{self.rel_s():.3f}s) No app RESP/PUSH for {app_silence_s:.1f}s "
                    f"(last UDP RX was {udp_silence_s:.1f}s ago)! "
                    f"last_app_rx={self.last_app_rx_info} last_una={self.last_server_una} "
                    f"max_una={self.max_server_una} una_resets={len(self.stats['una_resets'])} "
                    f"unacked_sns={sorted(self.unacked.keys())}",
                    force_console=True,
                )

    async def poll_2_1_loop(self) -> None:
        if self.poll_2_1_sec <= 0:
            return
        await self.join_ok.wait()
        while not self.stop_event.is_set():
            self.send_app_request(
                svc=2,
                cmd=1,
                body_pb=pb_bytes(1, b""),
                include_f18=True,
                f14_val=self.room_id,
                quiet=not self.verbose_console,
            )
            await asyncio.sleep(self.poll_2_1_sec)

    async def send_room_init_burst(self) -> None:
        await self.join_ok.wait()
        self.emit(f"[+] (+{self.rel_s():.3f}s) Sending optional real-client room-init burst...", force_console=True)
        # Exact bytes verified from real-client capture (#35, #36, #37, #38, #45, #51)
        self.send_app_request(svc=2, cmd=76, body_pb=pb_bytes(76, b""), include_f18=True, f14_val=self.room_id)
        self.send_app_request(
            svc=2,
            cmd=2112,
            body_pb=pb_bytes(2112, pb_bytes(1, enc_varint(MY_UID))),
            include_f18=True,
            f14_val=self.room_id,
        )
        self.send_app_request(
            svc=2,
            cmd=72,
            body_pb=pb_bytes(72, pb_str(1, "day") + pb_varint(3, 3)),
            include_f18=True,
            f14_val=self.room_id,
        )
        self.send_app_request(svc=2, cmd=81, body_pb=pb_bytes(81, b""), include_f18=True, f14_val=self.room_id)
        self.send_app_request(
            svc=2,
            cmd=2128,
            body_pb=pb_bytes(2128, pb_varint(1, 2026)),
            include_f18=True,
            f14_val=self.room_id,
        )
        self.send_app_request(svc=10, cmd=12, body_pb=pb_bytes(12, b""), include_f18=False, f14_val=self.room_id)

    async def session_loop(self) -> None:
        await self.auth_ok.wait()
        if self.auto_red_packet_rooms:
            self.emit(
                f"\n[+] [{self.ts_str()}] (+{self.rel_s():.3f}s) AUTH 200 OK! AUTO RED-PACKET ROOM WATCHER active; waiting for 1001:9 global banners...",
                force_console=True,
            )
        else:
            self.emit(
                f"\n[+] [{self.ts_str()}] (+{self.rel_s():.3f}s) AUTH 200 OK! Joining room {self.room_id}...",
                force_console=True,
            )
        if self.startup_2086 and not self.auto_red_packet_rooms:
            # Exact bytes verified from real-client capture #3 (06 00 00 00 B2 82 01 02 08 02)
            self.send_app_request(svc=2, cmd=2086, body_pb=pb_bytes(2086, pb_varint(1, 2)), include_f18=True)
        self.send_app_request(svc=5, cmd=1, body_pb=pb_bytes(1, b""), include_f18=False, quiet=not self.verbose_console)
        self.send_app_request(svc=7, cmd=1, body_pb=pb_bytes(1, b""), include_f18=True, quiet=not self.verbose_console)
        if not self.auto_red_packet_rooms:
            self.send_app_request(
                svc=2,
                cmd=4,
                body_pb=build_public_room_join_body(password=self.password),
                include_f18=True,
                f14_val=self.room_id,
                quiet=False,
                max_repeat_show=0 if self.verbose_console else 6,
            )
        hb_f14 = self.room_id if (self.hb_f14_room and not self.auto_red_packet_rooms) else None
        while not self.stop_event.is_set():
            await asyncio.sleep(HEARTBEAT_INTERVAL_SEC)
            if self.stop_event.is_set():
                break
            self.send_app_request(
                svc=1,
                cmd=2,
                body_pb=pb_bytes(2, b""),
                f14_val=hb_f14,
                quiet=not self.verbose_console,
            )

    def build_summary(self) -> Dict[str, Any]:
        catalog_clean = {}
        for k, v in sorted(self.stats["catalog"].items()):
            catalog_clean[k] = {
                "label": v["label"],
                "directions": sorted(v["directions"]),
                "count": v["count"],
                "codes": sorted(v["codes"]),
                "compressions": sorted(v["compressions"]),
                "hdr_field_nums": sorted(v["hdr_field_nums"]),
                "body_top_field_nums": sorted(v["body_top_field_nums"]),
            }

        def rtt_stats(vals: List[float]) -> Dict[str, Any]:
            if not vals:
                return {"count": 0}
            return {
                "count": len(vals),
                "min_ms": min(vals),
                "avg_ms": round(sum(vals) / len(vals), 2),
                "max_ms": max(vals),
            }

        return {
            "session": {
                "room_id": self.room_id,
                "server": f"{self.host}:{self.port}",
                "conv": f"0x{self.conv:08X}",
                "duration_s": round(self.rel_s(), 2),
                "exit_reason": self.exit_reason,
                "strict_kcp": self.strict_kcp,
                "hb_f14_room": self.hb_f14_room,
                "startup_2086": self.startup_2086,
                "poll_2_1_sec": self.poll_2_1_sec,
                "room_init": self.room_init,
                "password_supplied": self.password is not None,
                "my_uid": MY_UID,
            },
            "kcp_diagnostics": {
                "udp_tx_datagrams": self.stats["udp_tx_datagrams"],
                "udp_tx_bytes": self.stats["udp_tx_bytes"],
                "udp_rx_datagrams": self.stats["udp_rx_datagrams"],
                "udp_rx_bytes": self.stats["udp_rx_bytes"],
                "kcp_rx_push": self.stats["kcp_rx_push"],
                "kcp_rx_ack": self.stats["kcp_rx_ack"],
                "kcp_rx_wask": self.stats["kcp_rx_wask"],
                "kcp_rx_wins": self.stats["kcp_rx_wins"],
                "kcp_tx_ack": self.stats["kcp_tx_ack"],
                "kcp_tx_retx": self.stats["kcp_tx_retx"],
                "kcp_dup_sn": self.stats["kcp_dup_sn"],
                "kcp_ooo_sn": self.stats["kcp_ooo_sn"],
                "kcp_conv_mismatch": self.stats["kcp_conv_mismatch"],
                "unknown_udp_chunks": self.stats["unknown_udp_chunks"],
                "frame_anomalies": self.stats["frame_anomalies"],
                "snd_nxt": self.snd_nxt,
                "rcv_nxt": self.rcv_nxt,
                "rcv_buf_stuck": sorted(self.rcv_buf.keys()),
                "unacked_remaining": sorted(self.unacked.keys()),
                "last_server_una": self.last_server_una,
                "max_server_una": self.max_server_una,
                "una_resets": self.stats["una_resets"],
                "last_server_wnd": self.last_server_wnd,
                "last_app_rx_rel_s": round(self.last_app_rx_mono - self.t0, 3),
                "last_app_rx_info": self.last_app_rx_info,
                "retx_giveups": self.stats["retx_giveups"],
                "decompression_failures": self.stats["decompression_failures"],
                "rtt_heartbeat": rtt_stats(self.stats["rtt_ms_hb"]),
                "rtt_all": rtt_stats(self.stats["rtt_ms_all"]),
                "errors": self.stats["errors"],
            },
            "protocol_catalog": catalog_clean,
            "state_push_event_types_f1": dict(self.stats["state_event_counts"]),
            "msg_push_subtypes_f3": dict(self.stats["msg_subtype_counts"]),
            "rain_tracking": {
                "snapshot_f2047_outer": self.room_state.snapshot_f2047_outer,
                "snapshot_f2047_f8_upcoming": self.room_state.snapshot_f2047_f8,
                "live_countdowns_2053": self.room_state.live_countdowns_2053,
                "live_drop_starts_28": self.room_state.live_drop_starts_28,
                "gifts_1001_3": self.room_state.gifts_1001_3,
                "leaderboards_2_72": self.room_state.leaderboards_2_72,
                "leaderboards_1001_2_49": self.room_state.leaderboards_1001_2_49,
                "sync_polls_2_1_count": self.room_state.sync_polls_2_1_count,
                "sync_polls_2_1_diffs": self.room_state.sync_polls_2_1_diffs,
                "member_pages_2_81": self.room_state.member_pages_2_81,
                "rain_claims_observed_2_41": self.room_state.rain_claims_observed_2_41,
            },
            "room_state_final": {
                "room_id": self.room_state.room_id,
                "room_type": self.room_state.room_type,
                "host_uid": self.room_state.host_uid,
                "title": self.room_state.title,
                "notice": self.room_state.notice,
                "cover_url": self.room_state.cover_url,
                "welcome": self.room_state.welcome,
                "online_count": self.room_state.online_count,
                "f2053_flag": self.room_state.f2053_flag,
                "f2058_val": self.room_state.f2058_val,
                "last_rev": self.room_state.last_rev,
                "rev_gaps": self.room_state.rev_gaps,
                "seats": self.room_state.seats,
                "f40_info": self.room_state.f40_info,
                "banners": self.room_state.banners,
                "users_seen_count": len(self.room_state.users_seen),
                "unmapped_state_counts": dict(self.room_state.unmapped_state_counts),
                "unmapped_state_samples": dict(self.room_state.unmapped_state_samples),
                "unmapped_msg_counts": dict(self.room_state.unmapped_msg_counts),
                "unmapped_msg_samples": dict(self.room_state.unmapped_msg_samples),
            },
            "outbound_room_capabilities": self.cap_report,
        }

    def close_all(self) -> None:
        summary = self.build_summary()
        with open(self.summary_path, "w", encoding="utf-8") as sf:
            json.dump(summary, sf, indent=2, ensure_ascii=False, default=str)
        if not self.log_fp.closed:
            self.log_fp.write(
                f"\n[*] [{self.ts_str()}] (+{self.rel_s():.3f}s) Session closed (reason={self.exit_reason}).\n"
            )
            self.log_fp.flush()
            self.log_fp.close()
        if not self.events_fp.closed:
            self.events_fp.flush()
            self.events_fp.close()

        kd = summary["kcp_diagnostics"]
        rt = summary["rain_tracking"]
        print("\n=== SESSION SUMMARY ===", flush=True)
        print(
            f"Exit={self.exit_reason} | Duration={summary['session']['duration_s']}s | "
            f"TX={kd['udp_tx_datagrams']} ({kd['udp_tx_bytes']}B) | "
            f"RX={kd['udp_rx_datagrams']} ({kd['udp_rx_bytes']}B)",
            flush=True,
        )
        print(
            f"KCP: rx_push={kd['kcp_rx_push']} rx_ack={kd['kcp_rx_ack']} tx_ack={kd['kcp_tx_ack']} "
            f"retx={kd['kcp_tx_retx']} dup={kd['kcp_dup_sn']} ooo={kd['kcp_ooo_sn']} "
            f"last_una={kd['last_server_una']} max_una={kd['max_server_una']} "
            f"una_resets={len(kd['una_resets'])} decomp_fail={len(kd['decompression_failures'])}",
            flush=True,
        )
        print(
            f"Rain/Gift: f2047_outer={rt['snapshot_f2047_outer'] is not None} "
            f"f2047_f8_upcoming={rt['snapshot_f2047_f8_upcoming'] is not None} "
            f"cd_2053={len(rt['live_countdowns_2053'])} drops_28={len(rt['live_drop_starts_28'])} "
            f"gifts_1001_3={len(rt['gifts_1001_3'])} sync_2_1={rt['sync_polls_2_1_count']} "
            f"(diffs={len(rt['sync_polls_2_1_diffs'])})",
            flush=True,
        )
        print(f"Discovered (svc:cmd): {sorted(summary['protocol_catalog'].keys())}", flush=True)
        print(f"Room state f1 types: {summary['state_push_event_types_f1']}", flush=True)
        print(f"Room msg f3 subtypes: {summary['msg_push_subtypes_f3']}", flush=True)
        print(f"Saved:\n  - {self.log_path}\n  - {self.events_path}\n  - {self.summary_path}", flush=True)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="WePlay UDP 11000 KCP Client & Lossless Protocol Inspector")
    p.add_argument("--room", type=int, default=ROOM_ID, help="Target room ID (manual mode)")
    p.add_argument("--auto-red-packet-rooms", action="store_true", help="Wait for live 1001:9 red-packet banners, extract voice-room rid, look it up, and join automatically")
    p.add_argument("--host", type=str, default=SERVER_HOST, help="UDP gateway host (alt: 35.154.152.57)")
    p.add_argument("--port", type=int, default=SERVER_PORT, help="UDP gateway port")
    p.add_argument("--password", type=str, default=None, help='Room password (pass "" to send empty f4.f1)')
    p.add_argument("--hb-room", action="store_true", help="Send f14=room_id on svc=1 cmd=2 heartbeats")
    p.add_argument("--startup-2086", action="store_true", help="Send verified 2:2086 request after AUTH")
    p.add_argument("--poll-2-1", type=float, default=0.0, help="Poll svc=2 cmd=1 every N sec after JOIN (e.g. 2.0)")
    p.add_argument("--room-init", action="store_true", help="Send verified 2:76, 2:2112, 2:72, 2:81, 2:2128, 10:12 after JOIN")
    p.add_argument("--no-abort-on-join-fail", action="store_true", help="Keep running even if JOIN_ROOM != 200")
    p.add_argument("--stop-on-una-reset", action="store_true", help="Exit cleanly if server una drops >0 -> 0")
    p.add_argument("--quiet", action="store_true", help="Hide heartbeats and 2:1 sync polls from console")
    p.add_argument("--raw-hex", action="store_true", help="Save raw hex for every packet in events.jsonl")
    p.add_argument("--duration", type=float, default=0.0, help="Auto-stop after N seconds (0 = Ctrl+C)")
    p.add_argument("--legacy-kcp", action="store_true", help="Disable strict OOO KCP receive buffer (A/B test)")
    return p.parse_args()


async def main() -> None:
    args = parse_args()
    script_dir = os.path.dirname(os.path.abspath(__file__)) if "__file__" in globals() else os.getcwd()
    file_tag = "auto_red_packet_rooms" if args.auto_red_packet_rooms else f"public_room_{args.room}"
    log_path = os.path.join(script_dir, f"{file_tag}_log.txt")
    events_path = os.path.join(script_dir, f"{file_tag}_events.jsonl")
    summary_path = os.path.join(script_dir, f"{file_tag}_summary.json")

    loop = asyncio.get_running_loop()
    client = WePlayPublicRoomClient(
        host=args.host,
        port=args.port,
        room_id=args.room,
        log_path=log_path,
        events_path=events_path,
        summary_path=summary_path,
        password=args.password,
        verbose_console=VERBOSE_CONSOLE and not args.quiet,
        strict_kcp=not args.legacy_kcp,
        hb_f14_room=HEARTBEAT_F14_ROOM or args.hb_room,
        startup_2086=args.startup_2086,
        poll_2_1_sec=args.poll_2_1,
        room_init=args.room_init,
        abort_on_join_fail=not args.no_abort_on_join_fail,
        stop_on_una_reset=args.stop_on_una_reset,
        raw_hex_all=LOG_RAW_HEX_ALL or args.raw_hex,
        auto_red_packet_rooms=args.auto_red_packet_rooms,
    )
    transport, _ = await loop.create_datagram_endpoint(
        lambda: client, remote_addr=(args.host, args.port)
    )

    tasks = [
        asyncio.create_task(client.retransmit_loop()),
        asyncio.create_task(client.session_loop()),
    ]
    if args.poll_2_1 > 0 and not args.auto_red_packet_rooms:
        tasks.append(asyncio.create_task(client.poll_2_1_loop()))
    if args.room_init and not args.auto_red_packet_rooms:
        tasks.append(asyncio.create_task(client.send_room_init_burst()))

    auth_body = build_auth_body(TOKEN, CLIENT_IP, APP_VERSION, WPDID)
    client.send_app_request(svc=1, cmd=1, body_pb=auth_body, quiet=False)

    start = time.monotonic()
    try:
        while not client.stop_event.is_set():
            await asyncio.sleep(0.25)
            if args.duration > 0 and (time.monotonic() - start) >= args.duration:
                client.request_stop("duration_reached")
                break
    except (KeyboardInterrupt, asyncio.CancelledError):
        client.request_stop("keyboard_interrupt")
    finally:
        for t in tasks:
            t.cancel()
        transport.close()
        client.close_all()


# Android/Chaquopy entrypoint. Runs the same verified auto-room client without CLI parsing.
_embedded_loop = None
_embedded_client = None

def run_auto(output_dir: str) -> None:
    """Blocking entrypoint intended to run on a dedicated Android background thread."""
    os.makedirs(output_dir, exist_ok=True)
    asyncio.run(_run_auto(output_dir))

async def _run_auto(output_dir: str) -> None:
    global _embedded_loop, _embedded_client
    _embedded_loop = asyncio.get_running_loop()
    tag = "auto_red_packet_rooms"
    client = WePlayPublicRoomClient(
        host=SERVER_HOST,
        port=SERVER_PORT,
        room_id=0,
        log_path=os.path.join(output_dir, tag + "_log.txt"),
        events_path=os.path.join(output_dir, tag + "_events.jsonl"),
        summary_path=os.path.join(output_dir, tag + "_summary.json"),
        password=None,
        verbose_console=False,
        strict_kcp=True,
        hb_f14_room=False,
        startup_2086=False,
        poll_2_1_sec=0.0,
        room_init=False,
        abort_on_join_fail=False,
        stop_on_una_reset=False,
        raw_hex_all=False,
        auto_red_packet_rooms=True,
    )
    _embedded_client = client
    loop = _embedded_loop
    transport, _ = await loop.create_datagram_endpoint(
        lambda: client, remote_addr=(SERVER_HOST, SERVER_PORT)
    )
    tasks = [
        asyncio.create_task(client.retransmit_loop()),
        asyncio.create_task(client.session_loop()),
    ]
    auth_body = build_auth_body(TOKEN, CLIENT_IP, APP_VERSION, WPDID)
    client.send_app_request(svc=1, cmd=1, body_pb=auth_body, quiet=False)
    try:
        while not client.stop_event.is_set():
            await asyncio.sleep(0.25)
    finally:
        for task in tasks:
            task.cancel()
        transport.close()
        client.close_all()
        _embedded_client = None
        _embedded_loop = None

def stop_auto() -> None:
    """Thread-safe stop request from Android service."""
    loop = _embedded_loop
    client = _embedded_client
    if loop is not None and client is not None:
        loop.call_soon_threadsafe(client.request_stop, "android_capture_stopped")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass