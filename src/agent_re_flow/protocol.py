"""Wire, Serial, USB, and Industrial Binary Protocol Inference Engine.

Clean-room deterministic analyzer inspired by usb-rea (MIT):
  - Loads hex-dump text files, JSONL frame records, or classic .pcap packet payloads
  - Infers common frame header/preamble bytes and length field candidates
  - Classifies byte positions (constant, monotonic counter, low-cardinality enum/opcode, varying payload)
  - Automatically discovers trailing checksum / CRC algorithms across 9 standard families (LE & BE)
  - Generates a standalone, runnable Python protocol dissector & CRC verifier scaffold
"""

from __future__ import annotations

import json
import re
import struct
import zlib
from pathlib import Path
from typing import Any

HEX_TOKEN_RE = re.compile(r"[0-9a-fA-F]{2}")


def crc16_modbus(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc & 0xFFFF


def crc16_ccitt_false(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc & 0xFFFF


def crc16_xmodem(data: bytes) -> int:
    crc = 0x0000
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc & 0xFFFF


def crc8_maxim(data: bytes) -> int:
    crc = 0x00
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0x8C
            else:
                crc >>= 1
    return crc & 0xFF


def sum8(data: bytes) -> int:
    return sum(data) & 0xFF


def xor8(data: bytes) -> int:
    acc = 0
    for b in data:
        acc ^= b
    return acc & 0xFF


def crc32_ieee(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


CHECKSUM_CANDIDATES: list[tuple[str, int, str, Any]] = [
    ("crc16_modbus_le", 2, "<H", crc16_modbus),
    ("crc16_modbus_be", 2, ">H", crc16_modbus),
    ("crc16_ccitt_false_be", 2, ">H", crc16_ccitt_false),
    ("crc16_ccitt_false_le", 2, "<H", crc16_ccitt_false),
    ("crc16_xmodem_be", 2, ">H", crc16_xmodem),
    ("crc16_xmodem_le", 2, "<H", crc16_xmodem),
    ("crc8_maxim", 1, "B", crc8_maxim),
    ("sum8", 1, "B", sum8),
    ("xor8", 1, "B", xor8),
    ("crc32_ieee_le", 4, "<I", crc32_ieee),
    ("crc32_ieee_be", 4, ">I", crc32_ieee),
]


def load_frames_from_file(path: str | Path) -> list[dict[str, Any]]:
    """Load binary frames from .pcap, .jsonl, .json, or hex-lines text files."""
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Capture file not found: {p}")

    raw = p.read_bytes()
    frames: list[dict[str, Any]] = []

    # Classic PCAP
    if len(raw) >= 24 and raw[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        endian = "<" if raw[:4] == b"\xd4\xc3\xb2\xa1" else ">"
        pos = 24
        idx = 0
        while pos + 16 <= len(raw) and idx < 2000:
            ts_sec, ts_usec, incl_len, _ = struct.unpack_from(endian + "IIII", raw, pos)
            pos += 16
            if pos + incl_len > len(raw):
                break
            payload = raw[pos : pos + incl_len]
            pos += incl_len
            frames.append({"index": idx, "timestamp": ts_sec + ts_usec / 1e6, "data": payload, "label": ""})
            idx += 1
        return frames

    text = raw.decode("utf-8", errors="replace").strip()
    if p.suffix.lower() == ".json":
        obj = json.loads(text)
        items = obj if isinstance(obj, list) else obj.get("frames", [])
        for i, item in enumerate(items):
            if isinstance(item, str):
                b = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", item))
                frames.append({"index": i, "data": b, "label": ""})
            elif isinstance(item, dict) and "hex" in item:
                b = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", str(item["hex"])))
                frames.append({"index": i, "data": b, "label": str(item.get("label", ""))})
        return frames

    for _i, raw_line in enumerate(text.splitlines()):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("{"):
            try:
                obj = json.loads(line)
                hx = str(obj.get("hex") or obj.get("payload") or obj.get("data") or "")
                b = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", hx))
                if b:
                    frames.append({"index": len(frames), "data": b, "label": str(obj.get("label", ""))})
                continue
            except Exception:
                pass
        # Split optional comment/label after `|` or `#`
        label = ""
        hex_part = line
        if "|" in line:
            label, hex_part = [x.strip() for x in line.split("|", 1)]
        elif "#" in line:
            hex_part, label = [x.strip() for x in line.split("#", 1)]
        hex_clean = re.sub(r"0x", "", hex_part, flags=re.IGNORECASE)
        tokens = HEX_TOKEN_RE.findall(hex_clean)
        if tokens:
            frames.append({"index": len(frames), "data": bytes(int(t, 16) for t in tokens), "label": label})
    return frames


def infer_protocol(
    path: str | Path,
    *,
    scaffold_out: str | Path | None = None,
) -> dict[str, Any]:
    """Infer wire/serial/USB protocol structure and checksum algorithm from captured frames."""
    frames = load_frames_from_file(path)
    if not frames:
        raise ValueError(f"No valid hex/binary frames found in {path}")

    blobs = [f["data"] for f in frames]
    lengths = [len(b) for b in blobs]
    min_len = min(lengths)
    max_len = max(lengths)
    fixed_length = min_len == max_len

    # Longest common prefix (preamble / magic header)
    prefix_bytes: list[int] = []
    for i in range(min_len):
        vals = {b[i] for b in blobs}
        if len(vals) == 1:
            prefix_bytes.append(next(iter(vals)))
        else:
            break

    # Test trailing checksum / CRC candidates (checking both full prefix and post-magic slice)
    checksum_matches: list[dict[str, Any]] = []
    for name, width, fmt, fn in CHECKSUM_CANDIDATES:
        if min_len <= width + 1:
            continue
        for start_off in (0, 1, 2):
            if start_off >= min_len - width:
                continue
            ok_count = 0
            for b in blobs:
                body = b[start_off : len(b) - width]
                expected = struct.unpack_from(fmt, b, len(b) - width)[0]
                if fn(body) == expected:
                    ok_count += 1
            ratio = ok_count / len(blobs)
            if ratio >= 0.8:
                checksum_matches.append(
                    {
                        "algorithm": name,
                        "width_bytes": width,
                        "endian_format": fmt,
                        "coverage_start_byte": start_off,
                        "matched_frames": ok_count,
                        "total_frames": len(blobs),
                        "match_rate": round(ratio, 4),
                    }
                )
    checksum_matches.sort(key=lambda x: (-x["match_rate"], -x["width_bytes"], x["coverage_start_byte"]))
    best_checksum = checksum_matches[0] if checksum_matches else None

    # Byte-position role inference up to min_len
    chk_width = best_checksum["width_bytes"] if best_checksum else 0
    fields: list[dict[str, Any]] = []
    for pos in range(min_len):
        vals = [b[pos] for b in blobs]
        uniq = sorted(set(vals))
        if fixed_length and pos >= min_len - chk_width and chk_width > 0:
            role = f"checksum({best_checksum['algorithm']})"
        elif len(uniq) == 1:
            role = f"constant(0x{uniq[0]:02x})"
        elif len(blobs) >= 3 and all(((vals[i + 1] - vals[i]) & 0xFF) == 1 for i in range(len(vals) - 1)):
            role = "counter(+1)"
        elif all(b[pos] == len(b) for b in blobs) or all(b[pos] == len(b) - pos - 1 for b in blobs) or all(
            b[pos] == len(b) - pos - 1 - chk_width for b in blobs
        ):
            role = "length_field"
        elif len(uniq) <= min(4, max(2, len(blobs) // 2)):
            role = "enum_or_opcode"
        else:
            role = "payload"
        fields.append(
            {
                "byte_index": pos,
                "role": role,
                "unique_count": len(uniq),
                "sample_values": [f"0x{v:02x}" for v in uniq[:8]],
            }
        )

    result: dict[str, Any] = {
        "target": str(Path(path).resolve()),
        "frame_count": len(blobs),
        "fixed_length": fixed_length,
        "min_length": min_len,
        "max_length": max_len,
        "common_prefix_hex": bytes(prefix_bytes).hex(),
        "best_checksum": best_checksum,
        "all_checksum_candidates": checksum_matches[:8],
        "field_layout": fields,
        "sample_frames": [
            {"index": f["index"], "label": f["label"], "length": len(f["data"]), "hex": f["data"].hex()}
            for f in frames[:10]
        ],
    }

    if scaffold_out is not None:
        out_p = Path(scaffold_out).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(_generate_dissector_code(result), encoding="utf-8")
        result["generated_dissector"] = str(out_p)

    return result


def _generate_dissector_code(spec: dict[str, Any]) -> str:
    """Generate a self-contained Python protocol dissector & validator from inferred spec."""
    best = spec.get("best_checksum")
    algo = best["algorithm"] if best else "none"
    width = best["width_bytes"] if best else 0
    fmt = best["endian_format"] if best else ""
    start_off = best["coverage_start_byte"] if best else 0
    prefix = spec.get("common_prefix_hex", "")

    return f'''"""Auto-generated protocol dissector by agent-re-flow (from {Path(spec["target"]).name})."""

from __future__ import annotations

import struct
import zlib
from typing import Any

COMMON_PREFIX = bytes.fromhex({prefix!r})
CHECKSUM_ALGO = {algo!r}
CHECKSUM_WIDTH = {width}
CHECKSUM_FMT = {fmt!r}
CHECKSUM_START = {start_off}


def _crc16_modbus(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc >> 1) ^ 0xA001) if (crc & 1) else (crc >> 1)
    return crc & 0xFFFF


def _crc16_ccitt_false(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = (((crc << 1) ^ 0x1021) & 0xFFFF) if (crc & 0x8000) else ((crc << 1) & 0xFFFF)
    return crc & 0xFFFF


def _crc16_xmodem(data: bytes) -> int:
    crc = 0x0000
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = (((crc << 1) ^ 0x1021) & 0xFFFF) if (crc & 0x8000) else ((crc << 1) & 0xFFFF)
    return crc & 0xFFFF


def _crc8_maxim(data: bytes) -> int:
    crc = 0x00
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc >> 1) ^ 0x8C) if (crc & 1) else (crc >> 1)
    return crc & 0xFF


def compute_checksum(body: bytes) -> int:
    if CHECKSUM_ALGO.startswith("crc16_modbus"):
        return _crc16_modbus(body)
    if CHECKSUM_ALGO.startswith("crc16_ccitt_false"):
        return _crc16_ccitt_false(body)
    if CHECKSUM_ALGO.startswith("crc16_xmodem"):
        return _crc16_xmodem(body)
    if CHECKSUM_ALGO == "crc8_maxim":
        return _crc8_maxim(body)
    if CHECKSUM_ALGO == "sum8":
        return sum(body) & 0xFF
    if CHECKSUM_ALGO == "xor8":
        acc = 0
        for b in body:
            acc ^= b
        return acc & 0xFF
    if CHECKSUM_ALGO.startswith("crc32_ieee"):
        return zlib.crc32(body) & 0xFFFFFFFF
    return 0


def parse_frame(frame: bytes) -> dict[str, Any]:
    prefix_ok = frame.startswith(COMMON_PREFIX) if COMMON_PREFIX else True
    checksum_ok = True
    payload = frame[len(COMMON_PREFIX) :]
    if CHECKSUM_WIDTH > 0 and len(frame) > CHECKSUM_START + CHECKSUM_WIDTH:
        body = frame[CHECKSUM_START : len(frame) - CHECKSUM_WIDTH]
        observed = struct.unpack_from(CHECKSUM_FMT, frame, len(frame) - CHECKSUM_WIDTH)[0]
        checksum_ok = compute_checksum(body) == observed
        payload = frame[len(COMMON_PREFIX) : len(frame) - CHECKSUM_WIDTH]
    return {{
        "length": len(frame),
        "prefix_ok": prefix_ok,
        "checksum_ok": checksum_ok,
        "payload_hex": payload.hex(),
    }}
'''
