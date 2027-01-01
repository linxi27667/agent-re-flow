"""Industrial bus packet clustering & candidate parser inference engine (`bus-cluster`).

Zero-dependency deterministic clustering for mixed serial / Modbus RTU / custom binary / CAN bus logs:
  - Ingests SocketCAN (`candump`) logs, hex-dump lines, JSON/JSONL captures, and PCAP/PCAPNG
  - Automatically clusters packets by bus type, CAN ID, preamble/header signature, frame length,
    and validated CRC/checksum tail (across 20 standard algorithms)
  - Classifies per-cluster byte roles: header, constant, monotonic counter, length field,
    enum/opcode, varying payload (with u16 endian hints), and trailing checksum/CRC
  - Generates candidate Python `struct` / parser snippets, Kaitai Struct (`.ksy`) specs,
    and zero-CDN single-file offline HTML+SVG bus cluster dossiers
"""

from __future__ import annotations

import html
import json
import re
import struct
from collections import Counter
from pathlib import Path
from typing import Any

from agent_re_flow.protocol import (
    CHECKSUM_CANDIDATES,
    HEX_TOKEN_RE,
    crc16_modbus,
    load_frames_from_file,
)

# SocketCAN candump: "(1700000000.001) can0 181#0102030405060708" or "can0 181#0102..."
_CANDUMP_HASH_RE = re.compile(
    r"^(?:\(\s*(\d+(?:\.\d+)?)\s*\)\s+)?([A-Za-z0-9_.-]+)\s+([0-9a-fA-F]{3,8})#([0-9a-fA-F]*)\s*$"
)
# SocketCAN spaced format: "can0  181   [8]  01 02 03 04 05 06 07 08"
_CANDUMP_BRACKET_RE = re.compile(
    r"^(?:\(\s*(\d+(?:\.\d+)?)\s*\)\s+)?(?:([A-Za-z0-9_.-]+)\s+)?(?:0x)?([0-9a-fA-F]{1,8})\s+\[\s*(\d+)\s*\]\s+((?:[0-9a-fA-F]{2}(?:\s+|$))+)"
)

_MODBUS_FUNC_CODES = {1, 2, 3, 4, 5, 6, 15, 16, 23, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x8F, 0x90}


def _defang_html(text: Any) -> str:
    raw = str(text or "")
    return html.escape(raw.replace("https://", "hxxps://").replace("http://", "hxxp://"), quote=True)


def load_bus_frames(path: str | Path) -> list[dict[str, Any]]:
    """Load serial, Modbus, custom binary, PCAP/PCAPNG, JSON/JSONL, or SocketCAN bus frames."""
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Bus capture file not found: {p}")

    raw = p.read_bytes()
    # Binary PCAP / PCAPNG delegates directly to protocol loader
    if len(raw) >= 24 and raw[:4] in (b"\x0a\x0d\x0d\x0a", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        frames = load_frames_from_file(p)
        for f in frames:
            f.setdefault("bus", "binary")
            f.setdefault("can_id", None)
        return frames

    text = raw.decode("utf-8-sig", errors="replace").strip()
    if not text:
        return []

    if p.suffix.lower() == ".json":
        obj = json.loads(text)
        items = obj if isinstance(obj, list) else obj.get("frames", [])
        out: list[dict[str, Any]] = []
        for idx, item in enumerate(items):
            if isinstance(item, str):
                b = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", item))
                if b:
                    out.append({"index": idx, "bus": "serial", "can_id": None, "data": b, "label": ""})
            elif isinstance(item, dict):
                hx = str(item.get("hex") or item.get("data") or item.get("payload") or "")
                b = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", hx))
                cid = item.get("can_id", item.get("arbitration_id"))
                cid_str = f"0x{int(str(cid), 0):03X}" if cid is not None and str(cid).strip() != "" else None
                out.append({
                    "index": idx,
                    "bus": "can" if cid_str else str(item.get("bus", "serial")),
                    "can_id": cid_str,
                    "data": b,
                    "label": str(item.get("label", "")),
                    "timestamp": item.get("timestamp"),
                })
        return out

    frames_out: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("{"):
            try:
                obj = json.loads(line)
                hx = str(obj.get("hex") or obj.get("data") or obj.get("payload") or "")
                b = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", hx))
                cid = obj.get("can_id", obj.get("arbitration_id"))
                cid_str = f"0x{int(str(cid), 0):03X}" if cid is not None and str(cid).strip() != "" else None
                if b or cid_str:
                    frames_out.append({
                        "index": len(frames_out),
                        "bus": "can" if cid_str else str(obj.get("bus", "serial")),
                        "can_id": cid_str,
                        "data": b,
                        "label": str(obj.get("label", "")),
                        "timestamp": obj.get("timestamp"),
                    })
                continue
            except Exception:
                pass

        m_hash = _CANDUMP_HASH_RE.match(line)
        if m_hash:
            ts_s, iface, cid_hex, payload_hex = m_hash.groups()
            cid_int = int(cid_hex, 16)
            data = bytes.fromhex(payload_hex) if payload_hex else b""
            frames_out.append({
                "index": len(frames_out),
                "bus": "can",
                "iface": iface,
                "can_id": f"0x{cid_int:03X}" if cid_int <= 0x7FF else f"0x{cid_int:08X}",
                "data": data,
                "label": "",
                "timestamp": float(ts_s) if ts_s else None,
            })
            continue

        m_brk = _CANDUMP_BRACKET_RE.match(line)
        if m_brk:
            ts_s, iface, cid_hex, _dlc, data_part = m_brk.groups()
            cid_int = int(cid_hex, 16)
            toks = HEX_TOKEN_RE.findall(data_part)
            frames_out.append({
                "index": len(frames_out),
                "bus": "can",
                "iface": iface or "can0",
                "can_id": f"0x{cid_int:03X}" if cid_int <= 0x7FF else f"0x{cid_int:08X}",
                "data": bytes(int(t, 16) for t in toks),
                "label": "",
                "timestamp": float(ts_s) if ts_s else None,
            })
            continue

        # Generic hex line with optional label (`TX | AA 55 ...` or `AA 55 ... # comment`)
        label = ""
        hex_part = line
        if "|" in line:
            label, hex_part = [x.strip() for x in line.split("|", 1)]
        elif "#" in line:
            hex_part, label = [x.strip() for x in line.split("#", 1)]
        hex_clean = re.sub(r"0x", "", hex_part, flags=re.IGNORECASE)
        tokens = HEX_TOKEN_RE.findall(hex_clean)
        if tokens:
            frames_out.append({
                "index": len(frames_out),
                "bus": "serial",
                "can_id": None,
                "data": bytes(int(t, 16) for t in tokens),
                "label": label,
            })
    return frames_out


def _check_modbus_rtu(blob: bytes) -> bool:
    if len(blob) < 4 or blob[1] not in _MODBUS_FUNC_CODES:
        return False
    expected = struct.unpack_from("<H", blob, len(blob) - 2)[0]
    return crc16_modbus(blob[:-2]) == expected


def _detect_cluster_crc(blobs: list[bytes]) -> dict[str, Any] | None:
    if not blobs:
        return None
    min_len = min(len(b) for b in blobs)
    matches: list[dict[str, Any]] = []
    for name, width, fmt, fn in CHECKSUM_CANDIDATES:
        if min_len <= width + 1:
            continue
        for start_off in (0, 1, 2):
            if start_off >= min_len - width:
                continue
            ok = 0
            for b in blobs:
                expected = struct.unpack_from(fmt, b, len(b) - width)[0]
                if fn(b[start_off : len(b) - width]) == expected:
                    ok += 1
            rate = ok / len(blobs)
            if rate >= 0.85:
                matches.append({
                    "algorithm": name,
                    "width_bytes": width,
                    "endian_format": fmt,
                    "coverage_start_byte": start_off,
                    "matched_frames": ok,
                    "total_frames": len(blobs),
                    "match_rate": round(rate, 4),
                })
    if not matches:
        return None
    matches.sort(key=lambda m: (-m["match_rate"], -m["width_bytes"], m["coverage_start_byte"]))
    return matches[0]


def _detect_monotonic_counter(vals: list[int]) -> int | None:
    """Return small constant modular step (1..4, e.g. +1 seq or +2 tick) if vals form a monotonic counter."""
    if len(vals) < 3:
        return None
    diffs = [(vals[i + 1] - vals[i]) & 0xFF for i in range(len(vals) - 1)]
    if not (1 <= diffs[0] <= 4):
        return None
    if all(d == diffs[0] for d in diffs):
        return diffs[0]
    return None


def _analyze_cluster_fields(
    blobs: list[bytes],
    crc_tail: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    """Classify per-byte roles and synthesize merged candidate parser fields + struct format."""
    lengths = [len(b) for b in blobs]
    min_len = min(lengths)
    max_len = max(lengths)
    fixed_len = min_len == max_len
    chk_w = int(crc_tail["width_bytes"]) if crc_tail else 0

    # Leading constant prefix
    prefix_len = 0
    for i in range(max(0, min_len - chk_w)):
        if len({b[i] for b in blobs}) == 1:
            prefix_len += 1
        else:
            break

    byte_roles: list[dict[str, Any]] = []
    for pos in range(min_len):
        vals = [b[pos] for b in blobs]
        uniq = sorted(set(vals))
        step = _detect_monotonic_counter(vals)
        is_len_field = len(uniq) > 1 and (
            all(b[pos] == len(b) for b in blobs)
            or all(b[pos] == len(b) - pos - 1 for b in blobs)
            or all(b[pos] == len(b) - pos - 1 - chk_w for b in blobs)
        )
        if fixed_len and chk_w > 0 and pos >= min_len - chk_w:
            role = "checksum"
            detail = crc_tail["algorithm"] if crc_tail else "checksum"
        elif pos < prefix_len:
            role = "header"
            detail = f"0x{uniq[0]:02x}"
        elif len(uniq) == 1:
            role = "constant"
            detail = f"0x{uniq[0]:02x}"
        elif step is not None:
            role = "counter"
            detail = f"step(+{step})"
        elif is_len_field:
            role = "length_field"
            detail = "dynamic_len"
        elif len(uniq) <= min(6, max(2, len(blobs) // 2)) and len(blobs) >= 4:
            role = "enum_or_opcode"
            detail = f"{len(uniq)}_values"
        else:
            role = "varying_payload"
            detail = f"range[0x{min(uniq):02x}..0x{max(uniq):02x}]"

        byte_roles.append({
            "byte_index": pos,
            "role": role,
            "detail": detail,
            "unique_count": len(uniq),
            "min_hex": f"0x{min(uniq):02x}",
            "max_hex": f"0x{max(uniq):02x}",
            "sample_values": [f"0x{v:02x}" for v in uniq[:6]],
        })

    # Merge contiguous bytes into candidate structured parser fields
    cand_fields: list[dict[str, Any]] = []
    struct_parts: list[str] = []
    pos = 0
    payload_end = (min_len - chk_w) if fixed_len else min_len

    while pos < payload_end:
        r = byte_roles[pos]["role"]
        if r == "header":
            start = pos
            while pos < payload_end and byte_roles[pos]["role"] == "header":
                pos += 1
            sz = pos - start
            hdr_hex = blobs[0][start:pos].hex()
            cand_fields.append({
                "name": "header",
                "offset": start,
                "size": sz,
                "kind": "header",
                "struct_fmt": f"{sz}s",
                "constant_hex": hdr_hex,
            })
            struct_parts.append(f"{sz}s")
        elif r == "constant":
            start = pos
            while pos < payload_end and byte_roles[pos]["role"] == "constant":
                pos += 1
            sz = pos - start
            cand_fields.append({
                "name": f"const_{start}",
                "offset": start,
                "size": sz,
                "kind": "constant",
                "struct_fmt": f"{sz}s" if sz > 1 else "B",
                "constant_hex": blobs[0][start:pos].hex(),
            })
            struct_parts.append(f"{sz}s" if sz > 1 else "B")
        elif r == "counter":
            cand_fields.append({
                "name": f"seq_counter_{pos}",
                "offset": pos,
                "size": 1,
                "kind": "counter",
                "struct_fmt": "B",
                "detail": byte_roles[pos]["detail"],
            })
            struct_parts.append("B")
            pos += 1
        elif r == "length_field":
            cand_fields.append({
                "name": f"length_{pos}",
                "offset": pos,
                "size": 1,
                "kind": "length_field",
                "struct_fmt": "B",
            })
            struct_parts.append("B")
            pos += 1
        elif r == "enum_or_opcode":
            cand_fields.append({
                "name": f"opcode_{pos}",
                "offset": pos,
                "size": 1,
                "kind": "enum_or_opcode",
                "struct_fmt": "B",
                "values": byte_roles[pos]["sample_values"],
            })
            struct_parts.append("B")
            pos += 1
        else:
            start = pos
            while pos < payload_end and byte_roles[pos]["role"] == "varying_payload":
                pos += 1
            sz = pos - start
            entry: dict[str, Any] = {
                "name": f"payload_{start}",
                "offset": start,
                "size": sz,
                "kind": "varying_payload",
                "struct_fmt": "B" if sz == 1 else ("H" if sz == 2 else f"{sz}s"),
            }
            if sz == 2:
                u16le = [struct.unpack_from("<H", b, start)[0] for b in blobs]
                u16be = [struct.unpack_from(">H", b, start)[0] for b in blobs]
                entry["u16le_range"] = [min(u16le), max(u16le)]
                entry["u16be_range"] = [min(u16be), max(u16be)]
            cand_fields.append(entry)
            struct_parts.append(entry["struct_fmt"])

    if not fixed_len:
        cand_fields.append({
            "name": "var_tail",
            "offset": payload_end,
            "size": None,
            "kind": "variable_payload",
            "struct_fmt": "var",
        })

    if crc_tail and chk_w > 0:
        cfmt = crc_tail["endian_format"]
        cand_fields.append({
            "name": f"crc_{crc_tail['algorithm']}",
            "offset": (min_len - chk_w) if fixed_len else -chk_w,
            "size": chk_w,
            "kind": "checksum",
            "struct_fmt": cfmt.lstrip("<>"),
            "algorithm": crc_tail["algorithm"],
        })
        if fixed_len:
            struct_parts.append(cfmt.lstrip("<>"))

    endian = ">" if (crc_tail and str(crc_tail.get("endian_format", "")).startswith(">")) else "<"
    struct_fmt = f"{endian}{''.join(struct_parts)}" if fixed_len else "variable_length"
    return byte_roles, cand_fields, struct_fmt


def _build_cluster_ksy(cluster_id: str, fields: list[dict[str, Any]], endian: str = "le") -> str:
    lines = [
        "meta:",
        f"  id: {cluster_id}",
        f"  endian: {endian}",
        "seq:",
    ]
    for f in fields:
        lines.append(f"  - id: {f['name']}")
        if f["kind"] in ("header", "constant") and f.get("constant_hex"):
            hx = f["constant_hex"]
            arr = ", ".join(f"0x{hx[i:i+2]}" for i in range(0, len(hx), 2))
            lines.append(f"    contents: [{arr}]")
        elif f["size"] == 1:
            lines.append("    type: u1")
        elif f["size"] == 2:
            lines.append("    type: u2")
        elif f["size"] == 4:
            lines.append("    type: u4")
        elif f["size"] is None:
            lines.append("    size-eos: true")
        else:
            lines.append(f"    size: {f['size']}")
    return "\n".join(lines) + "\n"


def _cluster_signature_for_serial(
    frames: list[dict[str, Any]],
) -> dict[tuple[Any, ...], list[dict[str, Any]]]:
    """Deterministically partition raw serial/Modbus/custom binary frames into structural clusters."""
    # Pre-scan frequent 2-byte preambles (occurring >= 2 times)
    known_sync_preambles = {b"\xaa\x55", b"\x55\xaa", b"\x5a\xa5", b"\xa5\x5a", b"\xeb\x90", b"\xfe\xfe", b"\x7e\x7e"}
    prefix2_counts = Counter(f["data"][:2] for f in frames if len(f["data"]) >= 4)
    strong_known_preambles = {p2 for p2, cnt in prefix2_counts.items() if cnt >= 2 and p2 in known_sync_preambles}
    frequent_generic_preambles = {
        p2 for p2, cnt in prefix2_counts.items()
        if cnt >= max(3, int(len(frames) * 0.15)) and p2 not in strong_known_preambles
    }

    buckets: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for f in frames:
        b = f["data"]
        if len(b) == 0:
            continue
        # 1. Explicit CAN frame
        if f.get("can_id"):
            key: tuple[Any, ...] = ("can", f["can_id"], len(b))
            buckets.setdefault(key, []).append(f)
            continue

        # 2. Known explicit 2-byte sync preambles (AA 55, 5A A5, EB 90, etc.)
        if len(b) >= 4 and b[:2] in strong_known_preambles:
            p2_hex = b[:2].hex()
            key = ("framed", p2_hex, len(b))
            buckets.setdefault(key, []).append(f)
            continue

        # 3. Validated Modbus RTU frame (16-bit CRC16-Modbus-LE passes & valid function code)
        if _check_modbus_rtu(b):
            fc = b[1]
            # Distinguish Modbus request vs response cleanly by frame length (e.g. FC03 req=8B, resp=5+N)
            key = ("modbus_rtu", f"fc{fc:02x}", len(b))
            buckets.setdefault(key, []).append(f)
            continue

        # 4. Generic frequent 2-byte framed prefixes
        if len(b) >= 4 and b[:2] in frequent_generic_preambles:
            p2_hex = b[:2].hex()
            key = ("framed", p2_hex, len(b))
            buckets.setdefault(key, []).append(f)
            continue

        # 5. Fallback: cluster by (length, leading_byte) if leading byte recurs, else length
        key = ("raw", f"b0_{b[0]:02x}", len(b))
        buckets.setdefault(key, []).append(f)

    # Second pass: merge singleton raw buckets with identical length & valid shared CRC
    raw_singles = [k for k, v in buckets.items() if k[0] == "raw" and len(v) == 1]
    by_len_singles: dict[int, list[tuple[Any, ...]]] = {}
    for k in raw_singles:
        by_len_singles.setdefault(int(k[2]), []).append(k)
    for length, keys in by_len_singles.items():
        if len(keys) >= 2:
            merged_frames = [f for k in keys for f in buckets[k]]
            if _detect_cluster_crc([f["data"] for f in merged_frames]) is not None:
                for k in keys:
                    del buckets[k]
                buckets[("raw_crc", f"len{length}", length)] = merged_frames

    # Third pass: refine large framed buckets if byte[2] or byte[3] acts as an opcode with distinct constant layouts
    refined: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for key, grp in buckets.items():
        if key[0] == "framed" and len(grp) >= 6:
            min_l = min(len(f["data"]) for f in grp)
            split_done = False
            if min_l >= 6:
                # Check if byte 2 is a clean discriminator (2..4 values, each >=2 frames, differing payload signature)
                vals_b2 = Counter(f["data"][2] for f in grp)
                if 2 <= len(vals_b2) <= 4 and all(c >= 2 for c in vals_b2.values()):
                    # Only split if sub-groups actually gain extra constant bytes (not just a counter or payload byte)
                    step = _detect_monotonic_counter([f["data"][2] for f in grp])
                    if step is None:
                        base_const = sum(1 for pos in range(min_l) if len({f["data"][pos] for f in grp}) == 1)
                        sub_const_avg = sum(
                            sum(
                                1
                                for pos in range(min_l)
                                if len({f["data"][pos] for f in grp if f["data"][2] == op}) == 1
                            )
                            for op in vals_b2
                        ) / len(vals_b2)
                        if sub_const_avg >= base_const + 2.0:
                            for op in sorted(vals_b2):
                                sub = [f for f in grp if f["data"][2] == op]
                                refined[(*key, f"op{op:02x}")] = sub
                            split_done = True
            if not split_done:
                refined[key] = grp
        else:
            refined[key] = grp

    return refined


def cluster_bus_frames(
    path: str | Path,
    *,
    min_cluster_size: int = 1,
    out_html: str | Path | None = None,
    out_ksy_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Cluster industrial bus frames (serial/Modbus/custom binary/CAN) and infer per-cluster candidate parsers."""
    frames = load_bus_frames(path)
    if not frames:
        raise ValueError(f"No valid bus frames found in {path}")

    raw_buckets = _cluster_signature_for_serial(frames)
    total_frames = len(frames)

    clusters: list[dict[str, Any]] = []
    outliers: list[dict[str, Any]] = []

    sorted_buckets = sorted(raw_buckets.items(), key=lambda kv: (-len(kv[1]), str(kv[0])))
    for key, grp in sorted_buckets:
        if len(grp) < min_cluster_size:
            outliers.extend(grp)
            continue

        blobs = [f["data"] for f in grp]
        lengths = [len(b) for b in blobs]
        bus_kind = grp[0].get("bus", "serial")
        can_id = grp[0].get("can_id")

        # For Modbus RTU, CRC16-Modbus-LE is already verified; for all others run CRC discovery
        crc_tail = _detect_cluster_crc(blobs) if len(blobs) >= 2 or key[0] == "modbus_rtu" else None
        byte_roles, cand_fields, struct_fmt = _analyze_cluster_fields(blobs, crc_tail)

        # Build readable cluster identifier
        if key[0] == "can":
            cid_slug = f"can_{str(can_id).lower().replace('0x', '')}_dlc{lengths[0]}"
            protocol_hint = f"CAN Arbitration ID {can_id} (DLC={lengths[0]})"
        elif key[0] == "modbus_rtu":
            fc_hex = str(key[1])
            cid_slug = f"modbus_rtu_{fc_hex}_len{lengths[0]}"
            protocol_hint = f"Modbus RTU Function 0x{fc_hex[2:].upper()} ({lengths[0]} B)"
        elif key[0] == "framed":
            extra = f"_{key[3]}" if len(key) > 3 else ""
            cid_slug = f"framed_{key[1]}_len{key[2]}{extra}"
            protocol_hint = f"Framed Binary Preamble 0x{str(key[1]).upper()} ({key[2]} B)"
        else:
            cid_slug = f"cluster_{len(clusters) + 1}_len{min(lengths)}"
            protocol_hint = f"Unframed Binary Cluster ({min(lengths)}..{max(lengths)} B)"

        header_hex = ""
        for f_spec in cand_fields:
            if f_spec["kind"] == "header":
                header_hex = str(f_spec.get("constant_hex", ""))
                break

        endian = "be" if struct_fmt.startswith(">") else "le"
        ksy_text = _build_cluster_ksy(cid_slug, cand_fields, endian=endian)

        role_counts = Counter(br["role"] for br in byte_roles)
        clusters.append({
            "cluster_id": cid_slug,
            "protocol_hint": protocol_hint,
            "bus": bus_kind,
            "can_id": can_id,
            "frame_count": len(grp),
            "share_pct": round((len(grp) / total_frames) * 100.0, 2),
            "fixed_length": min(lengths) == max(lengths),
            "min_length": min(lengths),
            "max_length": max(lengths),
            "header_hex": header_hex,
            "crc_tail": crc_tail,
            "role_counts": {
                "header": role_counts.get("header", 0),
                "constant": role_counts.get("constant", 0),
                "counter": role_counts.get("counter", 0),
                "length_field": role_counts.get("length_field", 0),
                "enum_or_opcode": role_counts.get("enum_or_opcode", 0),
                "varying_payload": role_counts.get("varying_payload", 0),
                "checksum": role_counts.get("checksum", 0),
            },
            "byte_roles": byte_roles,
            "candidate_parser": {
                "struct_format": struct_fmt,
                "fields": cand_fields,
                "kaitai_ksy": ksy_text,
            },
            "sample_frames": [
                {
                    "index": f["index"],
                    "can_id": f.get("can_id"),
                    "length": len(f["data"]),
                    "hex": f["data"].hex(),
                    "label": f.get("label", ""),
                }
                for f in grp[:6]
            ],
        })

    if out_ksy_dir is not None:
        kdir = Path(out_ksy_dir).resolve()
        kdir.mkdir(parents=True, exist_ok=True)
        for cl in clusters:
            kp = kdir / f"{cl['cluster_id']}.ksy"
            kp.write_text(cl["candidate_parser"]["kaitai_ksy"], encoding="utf-8", newline="\n")
            cl["candidate_parser"]["ksy_file"] = str(kp)

    buses_detected = sorted({c["bus"] for c in clusters})
    result: dict[str, Any] = {
        "target": str(Path(path).resolve()),
        "total_frames": total_frames,
        "cluster_count": len(clusters),
        "outlier_frame_count": len(outliers),
        "buses_detected": buses_detected,
        "clusters": clusters,
        "outliers": [
            {"index": f["index"], "can_id": f.get("can_id"), "length": len(f["data"]), "hex": f["data"].hex()}
            for f in outliers[:20]
        ],
    }

    if out_html is not None:
        hp = Path(out_html).resolve()
        hp.parent.mkdir(parents=True, exist_ok=True)
        hp.write_text(render_bus_cluster_html(result), encoding="utf-8", newline="\n")
        result["html_report"] = str(hp)

    return result


def _render_cluster_layout_svg(cluster: dict[str, Any]) -> str:
    roles = cluster.get("byte_roles") or []
    if not roles:
        return ""
    color_map = {
        "header": "#334155",
        "constant": "#64748b",
        "counter": "#2563eb",
        "length_field": "#7c3aed",
        "enum_or_opcode": "#9333ea",
        "varying_payload": "#0d9488",
        "checksum": "#d97706",
    }
    short_tag = {
        "header": "HDR",
        "constant": "CST",
        "counter": "CNT",
        "length_field": "LEN",
        "enum_or_opcode": "OP",
        "varying_payload": "PAY",
        "checksum": "CRC",
    }
    n = min(len(roles), 32)
    cell_w = 34
    pad_x = 12
    w = max(420, pad_x * 2 + n * cell_w)
    h = 64
    cells: list[str] = []
    for i in range(n):
        br = roles[i]
        x = pad_x + i * cell_w
        col = color_map.get(br["role"], "#64748b")
        tag = short_tag.get(br["role"], "?")
        val_txt = br["detail"] if br["role"] in ("header", "constant") else tag
        cells.append(
            f'<text x="{x + cell_w / 2:.1f}" y="14" text-anchor="middle" fill="#64748b" font-size="9" '
            f'font-family="ui-monospace,monospace">B{i}</text>'
            f'<rect x="{x + 1}" y="20" width="{cell_w - 3}" height="32" rx="4" fill="{col}" opacity="0.92">'
            f"<title>Byte {i}: {_defang_html(br['role'])} ({_defang_html(br['detail'])})</title></rect>"
            f'<text x="{x + cell_w / 2:.1f}" y="40" text-anchor="middle" fill="#ffffff" font-size="9.5" '
            f'font-weight="700" font-family="ui-monospace,monospace">{_defang_html(val_txt[:4])}</text>'
        )
    return (
        f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" xmlns="http://www.w3.org/2000/svg" '
        f'role="img" aria-label="Byte role diagram for {_defang_html(cluster["cluster_id"])}">'
        + "".join(cells)
        + "</svg>"
    )


def render_bus_cluster_html(report: dict[str, Any]) -> str:
    """Render a zero-CDN single-file offline HTML+SVG bus clustering & parser inference dossier."""
    clusters = report.get("clusters") or []
    cards: list[str] = []
    for cl in clusters:
        svg = _render_cluster_layout_svg(cl)
        crc_s = (
            f"{cl['crc_tail']['algorithm']} ({cl['crc_tail']['match_rate'] * 100:.0f}%)"
            if cl.get("crc_tail")
            else "none"
        )
        frows = "".join(
            f"<tr><td class='mono'>{_defang_html(f['name'])}</td>"
            f"<td class='mono'>{f['offset']}</td>"
            f"<td class='mono'>{f['size'] if f['size'] is not None else 'var'}</td>"
            f"<td class='mono'>{_defang_html(f['kind'])}</td>"
            f"<td class='mono'>{_defang_html(f['struct_fmt'])}</td></tr>"
            for f in cl["candidate_parser"]["fields"]
        )
        cards.append(
            f"<section class='card'>"
            f"<div class='chdr'><div><span class='mono cid'>{_defang_html(cl['cluster_id'])}</span> "
            f"<span class='muted'>&middot; {_defang_html(cl['protocol_hint'])}</span></div>"
            f"<span class='pill'>{cl['frame_count']} frames ({cl['share_pct']:.1f}%) &middot; CRC: {_defang_html(crc_s)}</span></div>"
            f"<div style='overflow-x:auto;margin:10px 0;'>{svg}</div>"
            f"<div class='muted' style='margin-bottom:8px;'>Candidate Python struct: <code class='mono'>{_defang_html(cl['candidate_parser']['struct_format'])}</code></div>"
            f"<table><thead><tr><th>Field</th><th>Offset</th><th>Size</th><th>Kind</th><th>Struct</th></tr></thead><tbody>{frows}</tbody></table>"
            f"<details style='margin-top:10px;'><summary class='muted'>Candidate Kaitai Struct (.ksy)</summary>"
            f"<pre class='ksy'>{_defang_html(cl['candidate_parser']['kaitai_ksy'])}</pre></details>"
            f"</section>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Industrial Bus Packet Clustering — {_defang_html(Path(report['target']).name)}</title>
  <style>
    *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{ font-family: "Segoe UI", system-ui, sans-serif; background: #f8fafc; color: #0f172a; line-height: 1.5; padding: 24px 16px 48px; }}
    .wrap {{ max-width: 1120px; margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }}
    .hero, .card {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 18px; }}
    .chdr {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; border-bottom: 1px solid #e2e8f0; padding-bottom: 8px; }}
    .cid {{ font-weight: 700; font-size: 15px; color: #0f172a; }}
    .pill {{ background: #e0f2fe; color: #075985; font-size: 12px; font-weight: 600; padding: 3px 9px; border-radius: 999px; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; }}
    .kpi {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; }}
    .kpi-lbl {{ font-size: 11px; color: #64748b; text-transform: uppercase; }}
    .kpi-val {{ font-size: 20px; font-weight: 700; margin-top: 4px; font-family: ui-monospace, Consolas, monospace; }}
    .mono {{ font-family: ui-monospace, Consolas, monospace; }}
    .muted {{ color: #64748b; font-size: 13px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
    th, td {{ text-align: left; padding: 6px 10px; border-bottom: 1px solid #e2e8f0; }}
    th {{ background: #f1f5f9; color: #334155; }}
    pre.ksy {{ margin-top: 8px; background: #0f172a; color: #e2e8f0; padding: 10px 12px; border-radius: 6px; font-size: 11.5px; overflow-x: auto; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header class="hero">
      <h1>Industrial Bus Packet Clustering &amp; Parser Inference</h1>
      <div class="muted">Source: <span class="mono">{_defang_html(Path(report['target']).name)}</span> &middot; Zero-CDN Offline Archive</div>
    </header>
    <div class="kpis">
      <div class="kpi"><div class="kpi-lbl">Total Frames</div><div class="kpi-val">{report['total_frames']}</div></div>
      <div class="kpi"><div class="kpi-lbl">Clusters Found</div><div class="kpi-val">{report['cluster_count']}</div></div>
      <div class="kpi"><div class="kpi-lbl">Buses Detected</div><div class="kpi-val">{_defang_html(', '.join(report['buses_detected']) or 'none')}</div></div>
      <div class="kpi"><div class="kpi-lbl">Outlier Frames</div><div class="kpi-val">{report['outlier_frame_count']}</div></div>
    </div>
    {''.join(cards)}
  </div>
</body>
</html>
"""
