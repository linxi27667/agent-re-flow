"""Wire, Serial, USB, and Industrial Binary Protocol Inference Engine.

Clean-room deterministic analyzer inspired by usb-rea (MIT) and Kaitai Struct:
  - Loads hex-dump text files, JSON/JSONL frame records, classic .pcap, and .pcapng (incl. USBPcap / usbmon)
  - Infers common frame header/preamble bytes and length field candidates
  - Classifies byte positions (constant, monotonic counter, low-cardinality enum/opcode, varying payload)
  - Automatically discovers trailing (and interior) checksum / CRC algorithms across 20 candidates (LE & BE)
  - Performs labeled-action differential inference with leave-one-out cross-validated linear fits or lookup tables
  - Generates a standalone runnable Python protocol dissector AND optional Kaitai Struct (.ksy) schema
"""

from __future__ import annotations

import json
import re
import struct
import zlib
from pathlib import Path
from typing import Any

HEX_TOKEN_RE = re.compile(r"[0-9a-fA-F]{2}")


def _bit_reflect(val: int, width: int) -> int:
    out = 0
    for _ in range(width):
        out = (out << 1) | (val & 1)
        val >>= 1
    return out


def _crc(
    data: bytes,
    width: int,
    poly: int,
    init: int,
    refin: bool,
    refout: bool,
    xorout: int,
) -> int:
    top = 1 << (width - 1)
    mask = (1 << width) - 1
    crc = init
    for byte in data:
        b = _bit_reflect(byte, 8) if refin else byte
        crc ^= b << (width - 8)
        for _ in range(8):
            if crc & top:
                crc = ((crc << 1) ^ poly) & mask
            else:
                crc = (crc << 1) & mask
    if refout:
        crc = _bit_reflect(crc, width)
    return (crc ^ xorout) & mask


def crc16_modbus(data: bytes) -> int:
    return _crc(data, 16, 0x8005, 0xFFFF, True, True, 0x0000)


def crc16_usb(data: bytes) -> int:
    return _crc(data, 16, 0x8005, 0xFFFF, True, True, 0xFFFF)


def crc16_kermit(data: bytes) -> int:
    return _crc(data, 16, 0x1021, 0x0000, True, True, 0x0000)


def crc16_ccitt_false(data: bytes) -> int:
    return _crc(data, 16, 0x1021, 0xFFFF, False, False, 0x0000)


def crc16_xmodem(data: bytes) -> int:
    return _crc(data, 16, 0x1021, 0x0000, False, False, 0x0000)


def crc8(data: bytes) -> int:
    return _crc(data, 8, 0x07, 0x00, False, False, 0x00)


def crc8_maxim(data: bytes) -> int:
    return _crc(data, 8, 0x31, 0x00, True, True, 0x00)


def sum8(data: bytes) -> int:
    return sum(data) & 0xFF


def neg_sum8(data: bytes) -> int:
    return (-sum(data)) & 0xFF


def inv_sum8(data: bytes) -> int:
    return (~sum(data)) & 0xFF


def xor8(data: bytes) -> int:
    acc = 0
    for b in data:
        acc ^= b
    return acc & 0xFF


def sum16(data: bytes) -> int:
    return sum(data) & 0xFFFF


def sum16w_le(data: bytes) -> int:
    return (sum(data[0::2]) + (sum(data[1::2]) << 8)) & 0xFFFF


def crc32_ieee(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


# 20 standard checksum/CRC candidates across 8-, 16-, and 32-bit LE & BE
CHECKSUM_CANDIDATES: list[tuple[str, int, str, Any]] = [
    ("crc16_modbus_le", 2, "<H", crc16_modbus),
    ("crc16_modbus_be", 2, ">H", crc16_modbus),
    ("crc16_usb_le", 2, "<H", crc16_usb),
    ("crc16_usb_be", 2, ">H", crc16_usb),
    ("crc16_kermit_le", 2, "<H", crc16_kermit),
    ("crc16_kermit_be", 2, ">H", crc16_kermit),
    ("crc16_ccitt_false_be", 2, ">H", crc16_ccitt_false),
    ("crc16_ccitt_false_le", 2, "<H", crc16_ccitt_false),
    ("crc16_xmodem_be", 2, ">H", crc16_xmodem),
    ("crc16_xmodem_le", 2, "<H", crc16_xmodem),
    ("sum16_le", 2, "<H", sum16),
    ("sum16_be", 2, ">H", sum16),
    ("sum16w_le", 2, "<H", sum16w_le),
    ("crc8_maxim", 1, "B", crc8_maxim),
    ("crc8", 1, "B", crc8),
    ("sum8", 1, "B", sum8),
    ("neg_sum8", 1, "B", neg_sum8),
    ("inv_sum8", 1, "B", inv_sum8),
    ("xor8", 1, "B", xor8),
    ("crc32_ieee_le", 4, "<I", crc32_ieee),
    ("crc32_ieee_be", 4, ">I", crc32_ieee),
]


def _strip_usb_pseudo_header(pkt: bytes, link_type: int) -> bytes:
    """Strip USBPcap (249) or Linux usbmon mmapped (220) headers when present."""
    if link_type == 249 and len(pkt) >= 27:  # LINKTYPE_USBPCAP
        hdr_len = struct.unpack_from("<H", pkt, 0)[0]
        if 27 <= hdr_len <= len(pkt):
            return pkt[hdr_len:]
        return b""
    if link_type == 220 and len(pkt) >= 64:  # LINKTYPE_USB_LINUX_MMAPPED
        return pkt[64:]
    return pkt


def _load_pcapng_frames(raw: bytes) -> list[dict[str, Any]]:
    """Parse PCAPNG Enhanced/Simple Packet Blocks with USBPcap/usbmon payload stripping."""
    if len(raw) < 28 or raw[:4] != b"\x0a\x0d\x0d\x0a":
        return []
    endian = "<" if struct.unpack_from("<I", raw, 8)[0] == 0x1A2B3C4D else ">"
    link_types: list[int] = []
    frames: list[dict[str, Any]] = []
    pos = 0
    while pos + 12 <= len(raw) and len(frames) < 2000:
        btype, btotal = struct.unpack_from(endian + "II", raw, pos)
        if btotal < 12 or pos + btotal > len(raw):
            break
        if btype == 0x0A0D0D0A and btotal >= 28:
            if struct.unpack_from("<I", raw, pos + 8)[0] == 0x1A2B3C4D:
                endian = "<"
            elif struct.unpack_from(">I", raw, pos + 8)[0] == 0x1A2B3C4D:
                endian = ">"
            btotal = struct.unpack_from(endian + "I", raw, pos + 4)[0]
            if btotal < 28 or pos + btotal > len(raw):
                break
            link_types = []
        elif btype == 0x00000001 and btotal >= 20:  # IDB
            link_types.append(struct.unpack_from(endian + "H", raw, pos + 8)[0])
        elif btype == 0x00000006 and btotal >= 32:  # EPB
            iface_id, ts_hi, ts_lo, cap_len, _orig_len = struct.unpack_from(endian + "IIIII", raw, pos + 8)
            pkt_start = pos + 28
            pkt_end = pkt_start + cap_len
            if pkt_end <= pos + btotal - 4:
                pkt = raw[pkt_start:pkt_end]
                ltype = link_types[iface_id] if iface_id < len(link_types) else 0
                payload = _strip_usb_pseudo_header(pkt, ltype)
                if payload:
                    ts_val = ((ts_hi << 32) | ts_lo) / 1e6
                    frames.append(
                        {
                            "index": len(frames),
                            "timestamp": ts_val,
                            "data": payload,
                            "label": "",
                            "link_type": ltype,
                        }
                    )
        elif btype == 0x00000003 and btotal >= 16:  # SPB
            orig_len = struct.unpack_from(endian + "I", raw, pos + 8)[0]
            avail = btotal - 16
            cap_len = min(orig_len, avail)
            pkt = raw[pos + 12 : pos + 12 + cap_len]
            ltype = link_types[0] if link_types else 0
            payload = _strip_usb_pseudo_header(pkt, ltype)
            if payload:
                frames.append(
                    {
                        "index": len(frames),
                        "data": payload,
                        "label": "",
                        "link_type": ltype,
                    }
                )
        pos += btotal
    return frames


def load_frames_from_file(path: str | Path) -> list[dict[str, Any]]:
    """Load binary frames from .pcapng, .pcap, .jsonl, .json, or hex-lines text files."""
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Capture file not found: {p}")

    raw = p.read_bytes()
    frames: list[dict[str, Any]] = []

    # PCAPNG
    if len(raw) >= 28 and raw[:4] == b"\x0a\x0d\x0d\x0a":
        return _load_pcapng_frames(raw)

    # Classic PCAP
    if len(raw) >= 24 and raw[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        endian = "<" if raw[:4] == b"\xd4\xc3\xb2\xa1" else ">"
        link_type = struct.unpack_from(endian + "I", raw, 20)[0]
        pos = 24
        idx = 0
        while pos + 16 <= len(raw) and idx < 2000:
            ts_sec, ts_usec, incl_len, _ = struct.unpack_from(endian + "IIII", raw, pos)
            pos += 16
            if pos + incl_len > len(raw):
                break
            pkt = raw[pos : pos + incl_len]
            pos += incl_len
            payload = _strip_usb_pseudo_header(pkt, link_type)
            if payload:
                frames.append(
                    {
                        "index": idx,
                        "timestamp": ts_sec + ts_usec / 1e6,
                        "data": payload,
                        "label": "",
                        "link_type": link_type,
                    }
                )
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
                rec: dict[str, Any] = {"index": i, "data": b, "label": str(item.get("label", ""))}
                if "value" in item:
                    rec["value"] = item["value"]
                frames.append(rec)
        return frames

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("{"):
            try:
                obj = json.loads(line)
                hx = str(obj.get("hex") or obj.get("payload") or obj.get("data") or "")
                b = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", hx))
                if b:
                    rec = {"index": len(frames), "data": b, "label": str(obj.get("label", ""))}
                    if "value" in obj:
                        rec["value"] = obj["value"]
                    frames.append(rec)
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


def _fit_ols(xs: list[float], ys: list[float]) -> tuple[float, float] | None:
    n = len(xs)
    if n < 2:
        return None
    mx = sum(xs) / n
    my = sum(ys) / n
    denom = sum((x - mx) ** 2 for x in xs)
    if denom == 0:
        return None
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=False)) / denom
    intercept = my - slope * mx
    return slope, intercept


def _infer_labeled_actions(frames: list[dict[str, Any]], chk_width: int) -> dict[str, Any]:
    """Differential inference across labeled numeric actions with LOO cross-validation."""
    grouped: dict[str, list[tuple[float, bytes]]] = {}
    for f in frames:
        lbl = str(f.get("label") or "").strip()
        val = f.get("value")
        if lbl and isinstance(val, (int, float)) and not isinstance(val, bool):
            grouped.setdefault(lbl, []).append((float(val), f["data"]))

    if not grouped:
        return {}

    # Find opcode/discriminator bytes that separate >=2 label groups cleanly
    discriminators: list[dict[str, Any]] = []
    if len(grouped) >= 2:
        all_min = min(len(b) for grp in grouped.values() for _, b in grp)
        usable_end = max(0, all_min - chk_width)
        for pos in range(usable_end):
            per_label_vals: dict[str, set[int]] = {}
            for lbl, grp in grouped.items():
                per_label_vals[lbl] = {b[pos] for _, b in grp}
            # Constant within each label & disjoint across labels
            if all(len(s) == 1 for s in per_label_vals.values()):
                singles = [next(iter(s)) for s in per_label_vals.values()]
                if len(set(singles)) == len(singles):
                    discriminators.append(
                        {
                            "byte_index": pos,
                            "map": {lbl: f"0x{next(iter(s)):02x}" for lbl, s in per_label_vals.items()},
                        }
                    )

    actions: dict[str, Any] = {}
    for lbl, grp in sorted(grouped.items()):
        # Deduplicate by input value (keep first consistent observation)
        dedup: dict[float, bytes] = {}
        for v, b in grp:
            dedup.setdefault(v, b)
        pairs = sorted(dedup.items(), key=lambda x: x[0])
        if len(pairs) < 3:
            actions[lbl] = {
                "sample_count": len(pairs),
                "status": "insufficient_samples",
                "fields": [],
            }
            continue

        min_len = min(len(b) for _, b in pairs)
        usable_end = max(0, min_len - chk_width)
        xs = [p[0] for p in pairs]
        inferred_fields: list[dict[str, Any]] = []

        # Track byte offsets already explained as u16 linear fields
        covered_bytes: set[int] = set()

        def _try_encoding(
            pos: int,
            fmt: str,
            width: int,
            enc_name: str,
            *,
            _pairs: list[tuple[float, bytes]] = pairs,
            _xs: list[float] = xs,
        ) -> dict[str, Any] | None:
            ys = [float(struct.unpack_from(fmt, b, pos)[0]) for _, b in _pairs]
            if len(set(ys)) <= 1:
                return None
            # Reject trivial byte-swapped artifacts where u16 just has changing low byte covered elsewhere
            full_fit = _fit_ols(_xs, ys)
            if full_fit is None:
                return None
            slope, intercept = full_fit
            if abs(slope) < 1e-6:
                return None
            # Leave-one-out cross-validation: fit on all pairs excluding i, predict i exactly
            loo_ok = True
            for i in range(len(_xs)):
                tx = _xs[:i] + _xs[i + 1 :]
                ty = ys[:i] + ys[i + 1 :]
                fit = _fit_ols(tx, ty)
                if fit is None or round(fit[0] * _xs[i] + fit[1]) != int(ys[i]):
                    loo_ok = False
                    break
            if loo_ok:
                return {
                    "byte_index": pos,
                    "width_bytes": width,
                    "encoding": enc_name,
                    "model": "linear_loo_verified",
                    "slope": round(slope, 6),
                    "intercept": round(intercept, 6),
                    "formula": f"round(value * {round(slope, 4)} + {round(intercept, 4)})",
                }
            return None

        # Prefer u8 exact linear fit first, then u16le / u16be
        for pos in range(usable_end):
            hit = _try_encoding(pos, "B", 1, "u8")
            if hit:
                inferred_fields.append(hit)
                covered_bytes.add(pos)

        for pos in range(max(0, usable_end - 1)):
            if pos in covered_bytes or (pos + 1) in covered_bytes:
                continue
            for fmt, enc_name in (("<H", "u16le"), (">H", "u16be")):
                hit = _try_encoding(pos, fmt, 2, enc_name)
                if hit:
                    inferred_fields.append(hit)
                    covered_bytes.update((pos, pos + 1))
                    break

        # Fallback: record lookup table for any remaining varying byte positions
        for pos in range(usable_end):
            if pos in covered_bytes:
                continue
            vals = [b[pos] for _, b in pairs]
            if len(set(vals)) > 1:
                table = {
                    (str(int(v)) if v.is_integer() else str(v)): f"0x{b[pos]:02x}"
                    for v, b in pairs
                }
                inferred_fields.append(
                    {
                        "byte_index": pos,
                        "width_bytes": 1,
                        "encoding": "u8",
                        "model": "lookup_table",
                        "table": table,
                    }
                )

        actions[lbl] = {
            "sample_count": len(pairs),
            "status": "inferred",
            "fields": inferred_fields,
        }

    return {
        "discriminators": discriminators,
        "actions": actions,
    }


def _find_checksum_matches(blobs: list[bytes], min_len: int, fixed_length: bool) -> list[dict[str, Any]]:
    """Detect trailing checksums first; fall back to interior self-zeroed checksum positions."""
    matches: list[dict[str, Any]] = []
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
                matches.append(
                    {
                        "algorithm": name,
                        "width_bytes": width,
                        "endian_format": fmt,
                        "placement": "trailing",
                        "checksum_offset": -width,
                        "coverage_start_byte": start_off,
                        "matched_frames": ok_count,
                        "total_frames": len(blobs),
                        "match_rate": round(ratio, 4),
                    }
                )

    if matches:
        matches.sort(key=lambda x: (-x["match_rate"], -x["width_bytes"], x["coverage_start_byte"]))
        return matches

    # Fallback: interior checksum positions (self-bytes zeroed, like usb-rea covered())
    if not fixed_length or min_len < 4 or len(blobs) < 2:
        return matches

    varying_pos = [pos for pos in range(min_len) if len({b[pos] for b in blobs}) > 1]
    for name, width, fmt, fn in CHECKSUM_CANDIDATES:
        if min_len <= width + 1:
            continue
        for chk_off in varying_pos:
            if chk_off + width >= min_len:  # trailing already checked above
                continue
            for start_off in (0, 1, 2):
                if start_off > chk_off:
                    continue
                ok_count = 0
                for b in blobs:
                    buf = bytearray(b)
                    expected = struct.unpack_from(fmt, buf, chk_off)[0]
                    for k in range(width):
                        buf[chk_off + k] = 0
                    if fn(bytes(buf[start_off:])) == expected:
                        ok_count += 1
                ratio = ok_count / len(blobs)
                if ratio >= 0.8:
                    matches.append(
                        {
                            "algorithm": name,
                            "width_bytes": width,
                            "endian_format": fmt,
                            "placement": "interior_zero_self",
                            "checksum_offset": chk_off,
                            "coverage_start_byte": start_off,
                            "matched_frames": ok_count,
                            "total_frames": len(blobs),
                            "match_rate": round(ratio, 4),
                        }
                    )

    matches.sort(key=lambda x: (-x["match_rate"], -x["width_bytes"], x["coverage_start_byte"]))
    return matches


def infer_protocol(
    path: str | Path,
    *,
    scaffold_out: str | Path | None = None,
    ksy_out: str | Path | None = None,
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

    checksum_matches = _find_checksum_matches(blobs, min_len, fixed_length)
    best_checksum = checksum_matches[0] if checksum_matches else None

    # Byte-position role inference up to min_len
    chk_width = best_checksum["width_bytes"] if best_checksum and best_checksum.get("placement") == "trailing" else 0
    int_chk_range: range | None = None
    if best_checksum and best_checksum.get("placement") == "interior_zero_self":
        co = int(best_checksum["checksum_offset"])
        int_chk_range = range(co, co + int(best_checksum["width_bytes"]))

    fields: list[dict[str, Any]] = []
    for pos in range(min_len):
        vals = [b[pos] for b in blobs]
        uniq = sorted(set(vals))
        if fixed_length and pos >= min_len - chk_width and chk_width > 0:
            role = f"checksum({best_checksum['algorithm']})"
        elif int_chk_range is not None and pos in int_chk_range:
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

    labeled_actions = _infer_labeled_actions(frames, chk_width)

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
        "labeled_actions": labeled_actions,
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

    if ksy_out is not None:
        ksy_p = Path(ksy_out).resolve()
        ksy_p.parent.mkdir(parents=True, exist_ok=True)
        ksy_p.write_text(_generate_kaitai_ksy(result), encoding="utf-8")
        result["generated_ksy"] = str(ksy_p)

    return result


def _generate_kaitai_ksy(spec: dict[str, Any]) -> str:
    """Emit a clean Kaitai Struct (.ksy) YAML definition from an inferred protocol spec."""
    stem = re.sub(r"[^a-z0-9_]", "_", Path(spec["target"]).stem.lower()).strip("_") or "inferred_protocol"
    if stem[0].isdigit():
        stem = f"proto_{stem}"
    best = spec.get("best_checksum")
    endian = "be" if (best and str(best.get("endian_format", "")).startswith(">")) else "le"
    prefix_hex = str(spec.get("common_prefix_hex") or "")
    prefix_len = len(prefix_hex) // 2
    chk_width = int(best["width_bytes"]) if best and best.get("placement") == "trailing" else 0
    fields = spec.get("field_layout") or []

    lines: list[str] = [
        "meta:",
        f"  id: {stem}",
        f"  title: Inferred protocol from {Path(spec['target']).name}",
        f"  endian: {endian}",
        "seq:",
    ]

    pos = 0
    if prefix_len > 0:
        hex_list = ", ".join(f"0x{prefix_hex[i:i+2]}" for i in range(0, len(prefix_hex), 2))
        lines.append("  - id: preamble")
        lines.append(f"    contents: [{hex_list}]")
        pos = prefix_len

    payload_end = int(spec["min_length"]) - chk_width if spec.get("fixed_length") else pos
    if spec.get("fixed_length"):
        while pos < payload_end:
            f = fields[pos] if pos < len(fields) else {"role": "payload"}
            role = str(f["role"])
            if role.startswith("counter"):
                lines.append(f"  - id: seq_counter_{pos}")
                lines.append("    type: u1")
            elif role == "length_field":
                lines.append(f"  - id: length_{pos}")
                lines.append("    type: u1")
            elif role == "enum_or_opcode":
                lines.append(f"  - id: opcode_{pos}")
                lines.append("    type: u1")
            elif role.startswith("constant("):
                val_s = role[len("constant(") : -1]
                lines.append(f"  - id: const_{pos}")
                lines.append(f"    contents: [{val_s}]")
            else:
                # Merge consecutive payload bytes into a single field
                start = pos
                while pos < payload_end and pos < len(fields) and str(fields[pos]["role"]) == "payload":
                    pos += 1
                size = max(1, pos - start)
                lines.append(f"  - id: payload_{start}")
                lines.append(f"    size: {size}")
                continue
            pos += 1
    else:
        lines.append("  - id: payload")
        lines.append("    size-eos: true")

    if chk_width > 0 and best:
        ctype = {1: "u1", 2: "u2", 4: "u4"}.get(chk_width, f"u{chk_width}")
        lines.append(f"  - id: checksum_{best['algorithm']}")
        if chk_width in (1, 2, 4):
            lines.append(f"    type: {ctype}")
        else:
            lines.append(f"    size: {chk_width}")

    return "\n".join(lines) + "\n"


def _generate_dissector_code(spec: dict[str, Any]) -> str:
    """Generate a self-contained Python protocol dissector & validator from inferred spec."""
    best = spec.get("best_checksum")
    algo = best["algorithm"] if best else "none"
    width = best["width_bytes"] if best else 0
    fmt = best["endian_format"] if best else ""
    start_off = best["coverage_start_byte"] if best else 0
    placement = best.get("placement", "trailing") if best else "trailing"
    chk_off = best.get("checksum_offset", -width) if best else 0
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
CHECKSUM_PLACEMENT = {placement!r}
CHECKSUM_OFFSET = {chk_off}


def _bit_reflect(val: int, width: int) -> int:
    out = 0
    for _ in range(width):
        out = (out << 1) | (val & 1)
        val >>= 1
    return out


def _crc(data: bytes, width: int, poly: int, init: int, refin: bool, refout: bool, xorout: int) -> int:
    top, mask = 1 << (width - 1), (1 << width) - 1
    crc = init
    for byte in data:
        b = _bit_reflect(byte, 8) if refin else byte
        crc ^= b << (width - 8)
        for _ in range(8):
            crc = ((crc << 1) ^ poly) & mask if (crc & top) else (crc << 1) & mask
    if refout:
        crc = _bit_reflect(crc, width)
    return (crc ^ xorout) & mask


def compute_checksum(body: bytes) -> int:
    if CHECKSUM_ALGO.startswith("crc16_modbus"):
        return _crc(body, 16, 0x8005, 0xFFFF, True, True, 0x0000)
    if CHECKSUM_ALGO.startswith("crc16_usb"):
        return _crc(body, 16, 0x8005, 0xFFFF, True, True, 0xFFFF)
    if CHECKSUM_ALGO.startswith("crc16_kermit"):
        return _crc(body, 16, 0x1021, 0x0000, True, True, 0x0000)
    if CHECKSUM_ALGO.startswith("crc16_ccitt_false"):
        return _crc(body, 16, 0x1021, 0xFFFF, False, False, 0x0000)
    if CHECKSUM_ALGO.startswith("crc16_xmodem"):
        return _crc(body, 16, 0x1021, 0x0000, False, False, 0x0000)
    if CHECKSUM_ALGO == "crc8_maxim":
        return _crc(body, 8, 0x31, 0x00, True, True, 0x00)
    if CHECKSUM_ALGO == "crc8":
        return _crc(body, 8, 0x07, 0x00, False, False, 0x00)
    if CHECKSUM_ALGO == "sum8":
        return sum(body) & 0xFF
    if CHECKSUM_ALGO == "neg_sum8":
        return (-sum(body)) & 0xFF
    if CHECKSUM_ALGO == "inv_sum8":
        return (~sum(body)) & 0xFF
    if CHECKSUM_ALGO == "xor8":
        acc = 0
        for b in body:
            acc ^= b
        return acc & 0xFF
    if CHECKSUM_ALGO.startswith("sum16w_le"):
        return (sum(body[0::2]) + (sum(body[1::2]) << 8)) & 0xFFFF
    if CHECKSUM_ALGO.startswith("sum16"):
        return sum(body) & 0xFFFF
    if CHECKSUM_ALGO.startswith("crc32_ieee"):
        return zlib.crc32(body) & 0xFFFFFFFF
    return 0


def parse_frame(frame: bytes) -> dict[str, Any]:
    prefix_ok = frame.startswith(COMMON_PREFIX) if COMMON_PREFIX else True
    checksum_ok = True
    payload = frame[len(COMMON_PREFIX) :]
    if CHECKSUM_WIDTH > 0 and len(frame) > CHECKSUM_START + CHECKSUM_WIDTH:
        if CHECKSUM_PLACEMENT == "interior_zero_self" and CHECKSUM_OFFSET + CHECKSUM_WIDTH <= len(frame):
            buf = bytearray(frame)
            observed = struct.unpack_from(CHECKSUM_FMT, buf, CHECKSUM_OFFSET)[0]
            for k in range(CHECKSUM_WIDTH):
                buf[CHECKSUM_OFFSET + k] = 0
            checksum_ok = compute_checksum(bytes(buf[CHECKSUM_START:])) == observed
        else:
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
