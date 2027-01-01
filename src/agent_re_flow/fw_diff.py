"""Structured dual-version firmware differential auditing engine (`fw-diff`).

Zero-dependency deterministic comparison for bare-metal / RTOS firmware images
(.bin, .hex, .srec, .uf2, and .elf):
  - Chunked block-level diff heatmap and contiguous change hotspots
  - Entropy delta zones identifying encrypted / compressed / padding transitions
  - Added/removed strings, protocol constants (URLs/IPs/AT/MQTT/industrial tokens),
    crypto/CRC lookup tables, RTOS/middleware fingerprints, and embedded signatures
  - ARM Cortex-M vector table slot-by-slot diff, ESP-IDF header/partition diff,
    and ELF section size/entropy diff
  - Zero-CDN offline single-file HTML+SVG firmware diff dossier
"""

from __future__ import annotations

import html
import re
import struct
from pathlib import Path
from typing import Any

from agent_re_flow.binary_parser import compute_hashes, shannon_entropy
from agent_re_flow.deobfuscate import scan_crypto_artifacts
from agent_re_flow.firmware import (
    decode_intel_hex,
    decode_srec,
    decode_uf2,
    detect_cortex_m_vector_table,
    detect_esp_idf_image,
    detect_rtos_and_middleware,
    scan_embedded_signatures,
)

_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{5,180}")
_UTF16LE_STR_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,90}")
_URL_RE = re.compile(r"(?:https?|wss?|mqtts?|coap|ftp)://[^\s\"'<>]{4,120}", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_AT_CMD_RE = re.compile(r"\bAT\+[A-Z0-9_]{2,24}(?:=[A-Z0-9_?\"',.:-]+)?")
_VER_RE = re.compile(r"\bv?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?\b")
_PROTO_TOKEN_RE = re.compile(
    r"\b(?:MODBUS|CANOPEN|CAN_FD|RS485|RS232|UART\d*|SPI\d*|I2C\d*|MQTT|COAP|OTA_|BOOT_|CRC16|CRC32|AES_|SHA256|HMAC|TLS|DTLS|LwIP|FreeRTOS)[A-Za-z0-9_/:.-]{0,40}\b",
    re.IGNORECASE,
)

_CORTEX_M_VECTOR_NAMES: dict[int, str] = {
    0: "Initial_MSP",
    1: "Reset_Handler",
    2: "NMI_Handler",
    3: "HardFault_Handler",
    4: "MemManage_Handler",
    5: "BusFault_Handler",
    6: "UsageFault_Handler",
    11: "SVC_Handler",
    12: "DebugMon_Handler",
    14: "PendSV_Handler",
    15: "SysTick_Handler",
}


def _defang_html(text: Any) -> str:
    raw = str(text or "")
    return html.escape(raw.replace("https://", "hxxps://").replace("http://", "hxxp://"), quote=True)


def _safe_ascii(chunk: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)


def _read_cstr(table: bytes, off: int) -> str:
    if off < 0 or off >= len(table):
        return ""
    end = table.find(b"\x00", off)
    raw = table[off:] if end == -1 else table[off:end]
    return raw.decode("utf-8", errors="replace")


def _extract_elf_loadable_image(raw: bytes) -> tuple[bytes, int | None, list[dict[str, Any]]]:
    """Extract loadable PROGBITS image and section metadata from ELF32/ELF64 little-endian."""
    if len(raw) < 52 or raw[:4] != b"\x7fELF":
        return raw, None, []
    ei_class = raw[4]
    ei_data = raw[5]
    if ei_data != 1 or ei_class not in (1, 2):
        return raw, None, []

    sections: list[dict[str, Any]] = []
    prog_chunks: list[tuple[int, bytes]] = []

    if ei_class == 1:  # ELF32 LE
        (
            _e_type,
            _e_machine,
            _e_ver,
            _e_entry,
            _e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            _e_phentsize,
            _e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from("<HHIIIIIHHHHHH", raw, 16)
        if e_shoff == 0 or e_shnum == 0 or e_shentsize < 40 or e_shoff + e_shnum * e_shentsize > len(raw):
            return raw, None, []
        shdrs = [struct.unpack_from("<IIIIIIIIII", raw, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        shstr = b""
        if 0 <= e_shstrndx < len(shdrs):
            so, ss = shdrs[e_shstrndx][4], shdrs[e_shstrndx][5]
            if so + ss <= len(raw):
                shstr = raw[so : so + ss]
        for sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_size, *_rest in shdrs:
            sname = _read_cstr(shstr, sh_name)
            if not sname or sh_size == 0:
                continue
            blob = raw[sh_off : sh_off + sh_size] if sh_type != 8 and sh_off + sh_size <= len(raw) else b""
            sections.append({
                "name": sname,
                "address": hex(sh_addr),
                "size": int(sh_size),
                "entropy": shannon_entropy(blob) if blob else 0.0,
                "alloc": bool(sh_flags & 0x2),
                "exec": bool(sh_flags & 0x4),
                "write": bool(sh_flags & 0x1),
            })
            if (sh_flags & 0x2) and sh_type != 8 and blob:
                prog_chunks.append((int(sh_addr), blob))
    else:  # ELF64 LE
        if len(raw) < 64:
            return raw, None, []
        (
            _e_type,
            _e_machine,
            _e_ver,
            _e_entry,
            _e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            _e_phentsize,
            _e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from("<HHIQQQIHHHHHH", raw, 16)
        if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64 or e_shoff + e_shnum * e_shentsize > len(raw):
            return raw, None, []
        shdrs64 = [struct.unpack_from("<IIQQQQIIQQ", raw, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        shstr = b""
        if 0 <= e_shstrndx < len(shdrs64):
            so, ss = shdrs64[e_shstrndx][4], shdrs64[e_shstrndx][5]
            if so + ss <= len(raw):
                shstr = raw[so : so + ss]
        for sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_size, *_rest in shdrs64:
            sname = _read_cstr(shstr, sh_name)
            if not sname or sh_size == 0:
                continue
            blob = raw[sh_off : sh_off + sh_size] if sh_type != 8 and sh_off + sh_size <= len(raw) else b""
            sections.append({
                "name": sname,
                "address": hex(sh_addr),
                "size": int(sh_size),
                "entropy": shannon_entropy(blob) if blob else 0.0,
                "alloc": bool(sh_flags & 0x2),
                "exec": bool(sh_flags & 0x4),
                "write": bool(sh_flags & 0x1),
            })
            if (sh_flags & 0x2) and sh_type != 8 and blob:
                prog_chunks.append((int(sh_addr), blob))

    if not prog_chunks:
        return raw, None, sections

    min_addr = min(a for a, _ in prog_chunks)
    max_end = max(a + len(b) for a, b in prog_chunks)
    span = max_end - min_addr
    if span <= 0 or span > 16 * 1024 * 1024:
        # Non-contiguous high-gap ELF: concatenate sorted PROGBITS sections cleanly
        prog_chunks.sort(key=lambda x: x[0])
        return b"".join(b for _, b in prog_chunks), min_addr, sections

    buf = bytearray(b"\x00" * span)
    for addr, blob in prog_chunks:
        rel = addr - min_addr
        buf[rel : rel + len(blob)] = blob
    return bytes(buf), min_addr, sections


def _load_firmware_image(path: str | Path, base_address: int | None = None) -> dict[str, Any]:
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Firmware image not found: {p}")
    raw = p.read_bytes()
    ext = p.suffix.lower()
    fmt = "raw_bin"
    load_base = base_address
    elf_sections: list[dict[str, Any]] = []

    if len(raw) >= 52 and raw[:4] == b"\x7fELF":
        fmt = "elf32" if raw[4] == 1 else "elf64"
        image, elf_base, elf_sections = _extract_elf_loadable_image(raw)
        if load_base is None:
            load_base = elf_base
    elif ext == ".hex" or raw.lstrip().startswith(b":"):
        dec, hex_base = decode_intel_hex(raw.decode("ascii", errors="ignore"))
        if dec:
            fmt = "intel_hex"
            image = dec
            load_base = load_base if load_base is not None else hex_base
        else:
            image = raw
    elif ext in (".srec", ".s19", ".s28", ".s37", ".mot") or raw.lstrip()[:2] in (b"S0", b"S1", b"S2", b"S3"):
        dec, srec_base = decode_srec(raw.decode("ascii", errors="ignore"))
        if dec:
            fmt = "srec"
            image = dec
            load_base = load_base if load_base is not None else srec_base
        else:
            image = raw
    elif len(raw) >= 512 and raw[:8] == b"UF2\nWQ]\x9e":
        dec, uf2_base, _ = decode_uf2(raw)
        if dec:
            fmt = "uf2"
            image = dec
            load_base = load_base if load_base is not None else uf2_base
        else:
            image = raw
    else:
        image = raw

    return {
        "path": str(p),
        "name": p.name,
        "format": fmt,
        "raw_size": len(raw),
        "sha256": compute_hashes(raw)["sha256"],
        "image": image,
        "load_base": load_base,
        "elf_sections": elf_sections,
    }


def _classify_block_entropy(chunk: bytes, ent: float) -> str:
    if not chunk:
        return "absent"
    if all(b == 0xFF for b in chunk) or all(b == 0x00 for b in chunk):
        return "erased_or_zero_padding"
    # Account for Miller-Madow finite-sample entropy bias on smaller chunks (e.g. 256 B random ~7.15 bits/B)
    high_thresh = 6.95 if len(chunk) <= 320 else (7.15 if len(chunk) <= 768 else 7.3)
    if ent >= high_thresh:
        return "compressed_or_encrypted"
    if ent >= 4.2:
        return "code_or_structured_data"
    return "sparse_or_strings"


def _extract_image_strings(image: bytes, *, max_items: int = 3000) -> set[str]:
    out: set[str] = set()
    scan_blob = image if len(image) <= 8 * 1024 * 1024 else image[: 4 * 1024 * 1024] + image[-4 * 1024 * 1024 :]
    for m in _ASCII_STR_RE.finditer(scan_blob):
        s = m.group(0).decode("ascii", errors="ignore").strip()
        if len(s) >= 5:
            out.add(s)
            if len(out) >= max_items:
                break
    if len(out) < max_items:
        for m in _UTF16LE_STR_RE.finditer(scan_blob):
            s = m.group(0).decode("utf-16le", errors="ignore").strip()
            if len(s) >= 5:
                out.add(s)
                if len(out) >= max_items:
                    break
    return out


def _extract_protocol_constants(strings: set[str]) -> dict[str, set[str]]:
    buckets: dict[str, set[str]] = {
        "urls": set(),
        "ipv4s": set(),
        "at_commands": set(),
        "versions": set(),
        "protocol_tokens": set(),
    }
    for s in strings:
        for m in _URL_RE.findall(s):
            buckets["urls"].add(m)
        for m in _IPV4_RE.findall(s):
            buckets["ipv4s"].add(m)
        for m in _AT_CMD_RE.findall(s):
            buckets["at_commands"].add(m)
        for m in _VER_RE.findall(s):
            buckets["versions"].add(m)
        for m in _PROTO_TOKEN_RE.findall(s):
            buckets["protocol_tokens"].add(m)
    return buckets


def _diff_cortex_m_vectors(
    img_a: bytes,
    img_b: bytes,
    base_a: int | None,
    base_b: int | None,
    max_slots: int = 64,
) -> dict[str, Any]:
    vt_a = detect_cortex_m_vector_table(img_a, base_address=base_a)
    vt_b = detect_cortex_m_vector_table(img_b, base_address=base_b)
    if not vt_a.get("detected") and not vt_b.get("detected"):
        return {"detected": False, "changed_slots": []}

    off_a = int(vt_a["table_offset"], 16) if vt_a.get("detected") else 0
    off_b = int(vt_b["table_offset"], 16) if vt_b.get("detected") else 0
    slots_a = min(max_slots, max(0, (len(img_a) - off_a) // 4)) if vt_a.get("detected") else 0
    slots_b = min(max_slots, max(0, (len(img_b) - off_b) // 4)) if vt_b.get("detected") else 0
    n_slots = max(slots_a, slots_b)

    # Cap IRQ table at plausible end (stop after consecutive non-vector data past slot 16)
    changed_slots: list[dict[str, Any]] = []
    valid_slots = 0
    for idx in range(n_slots):
        va = struct.unpack_from("<I", img_a, off_a + idx * 4)[0] if idx < slots_a else None
        vb = struct.unpack_from("<I", img_b, off_b + idx * 4)[0] if idx < slots_b else None
        if idx >= 16:
            # Verify at least one side looks like 0 or Thumb handler address near flash base
            looks_a = va is not None and (va == 0 or ((va & 1) == 1 and 0x00000000 < va < 0x24000000))
            looks_b = vb is not None and (vb == 0 or ((vb & 1) == 1 and 0x00000000 < vb < 0x24000000))
            if not (looks_a or looks_b):
                break
        valid_slots += 1
        if va != vb:
            name = _CORTEX_M_VECTOR_NAMES.get(idx, f"IRQ{idx - 16}_Handler" if idx >= 16 else f"Reserved_{idx}")
            changed_slots.append({
                "slot": idx,
                "name": name,
                "addr_a": f"0x{va:08X}" if va is not None else None,
                "addr_b": f"0x{vb:08X}" if vb is not None else None,
                "delta": (vb - va) if (va is not None and vb is not None) else None,
            })

    return {
        "detected": True,
        "detected_a": bool(vt_a.get("detected")),
        "detected_b": bool(vt_b.get("detected")),
        "table_offset_a": vt_a.get("table_offset"),
        "table_offset_b": vt_b.get("table_offset"),
        "initial_msp_a": vt_a.get("initial_msp"),
        "initial_msp_b": vt_b.get("initial_msp"),
        "reset_handler_a": vt_a.get("reset_handler"),
        "reset_handler_b": vt_b.get("reset_handler"),
        "slots_compared": valid_slots,
        "changed_count": len(changed_slots),
        "changed_slots": changed_slots,
    }


def _diff_esp_idf(img_a: bytes, img_b: bytes) -> dict[str, Any]:
    ea = detect_esp_idf_image(img_a)
    eb = detect_esp_idf_image(img_b)
    if not ea["app_header"].get("detected") and not eb["app_header"].get("detected") and not ea["partitions"] and not eb["partitions"]:
        return {"detected": False}
    pa = {p["name"]: p for p in ea.get("partitions", [])}
    pb = {p["name"]: p for p in eb.get("partitions", [])}
    part_changes: list[dict[str, Any]] = []
    for name in sorted(set(pa) | set(pb)):
        a_item, b_item = pa.get(name), pb.get(name)
        if a_item and not b_item:
            part_changes.append({"name": name, "status": "removed", "size_a": a_item["size_bytes"], "size_b": 0})
        elif b_item and not a_item:
            part_changes.append({"name": name, "status": "added", "size_a": 0, "size_b": b_item["size_bytes"]})
        elif a_item and b_item and (
            a_item["size_bytes"] != b_item["size_bytes"]
            or a_item["flash_offset"] != b_item["flash_offset"]
            or a_item["encrypted"] != b_item["encrypted"]
        ):
            part_changes.append({
                "name": name,
                "status": "modified",
                "flash_offset_a": a_item["flash_offset"],
                "flash_offset_b": b_item["flash_offset"],
                "size_a": a_item["size_bytes"],
                "size_b": b_item["size_bytes"],
                "size_delta": b_item["size_bytes"] - a_item["size_bytes"],
                "encrypted_a": a_item["encrypted"],
                "encrypted_b": b_item["encrypted"],
            })
    return {
        "detected": True,
        "header_a": ea["app_header"],
        "header_b": eb["app_header"],
        "entry_changed": ea["app_header"].get("entry_point") != eb["app_header"].get("entry_point"),
        "partition_changes": part_changes,
    }


def _diff_elf_sections(secs_a: list[dict[str, Any]], secs_b: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not secs_a and not secs_b:
        return []
    ma = {s["name"]: s for s in secs_a}
    mb = {s["name"]: s for s in secs_b}
    out: list[dict[str, Any]] = []
    for name in sorted(set(ma) | set(mb)):
        sa, sb = ma.get(name), mb.get(name)
        if sa and not sb:
            out.append({"name": name, "status": "removed", "size_a": sa["size"], "size_b": 0, "size_delta": -sa["size"]})
        elif sb and not sa:
            out.append({"name": name, "status": "added", "size_a": 0, "size_b": sb["size"], "size_delta": sb["size"]})
        elif sa and sb:
            s_delta = sb["size"] - sa["size"]
            e_delta = round(sb["entropy"] - sa["entropy"], 4)
            if s_delta != 0 or abs(e_delta) >= 0.05:
                out.append({
                    "name": name,
                    "status": "modified",
                    "size_a": sa["size"],
                    "size_b": sb["size"],
                    "size_delta": s_delta,
                    "entropy_a": sa["entropy"],
                    "entropy_b": sb["entropy"],
                    "entropy_delta": e_delta,
                })
    out.sort(key=lambda x: (-abs(x["size_delta"]), x["name"]))
    return out


def diff_firmware_images(
    path_a: str | Path,
    path_b: str | Path,
    *,
    block_size: int | None = None,
    max_blocks: int = 128,
    entropy_threshold: float = 0.75,
    base_address: int | None = None,
    out_html: str | Path | None = None,
) -> dict[str, Any]:
    """Perform structured dual-version firmware diff with block heatmap, entropy shifts, strings/constants, and vector table diff."""
    fw_a = _load_firmware_image(path_a, base_address=base_address)
    fw_b = _load_firmware_image(path_b, base_address=base_address)
    img_a: bytes = fw_a["image"]
    img_b: bytes = fw_b["image"]

    max_len = max(len(img_a), len(img_b))
    min_len = min(len(img_a), len(img_b))
    identical = img_a == img_b

    if block_size is not None and block_size > 0:
        eff_block = int(block_size)
    else:
        eff_block = max(64, (max_len + max_blocks - 1) // max(1, max_blocks)) if max_len > 0 else 64
        # Snap to power-of-two friendly chunk for readable offsets
        if eff_block > 64:
            eff_block = ((eff_block + 63) // 64) * 64

    blocks: list[dict[str, Any]] = []
    total_changed_bytes = 0
    for off in range(0, max_len, eff_block):
        ca = img_a[off : off + eff_block]
        cb = img_b[off : off + eff_block]
        common = min(len(ca), len(cb))
        diff_cnt = sum(1 for i in range(common) if ca[i] != cb[i]) + abs(len(ca) - len(cb))
        total_changed_bytes += diff_cnt
        denom = max(len(ca), len(cb), 1)
        ratio = round(diff_cnt / denom, 4)
        ent_a = shannon_entropy(ca) if ca else 0.0
        ent_b = shannon_entropy(cb) if cb else 0.0
        ent_delta = round(ent_b - ent_a, 4)
        cls_a = _classify_block_entropy(ca, ent_a)
        cls_b = _classify_block_entropy(cb, ent_b)

        if not ca and cb:
            status = "added"
        elif ca and not cb:
            status = "removed"
        elif diff_cnt == 0:
            status = "identical"
        elif ratio <= 0.15:
            status = "patched"
        elif ratio <= 0.65:
            status = "modified"
        else:
            status = "rewritten"

        blocks.append({
            "block_index": len(blocks),
            "offset": off,
            "offset_hex": f"0x{off:08X}",
            "size_a": len(ca),
            "size_b": len(cb),
            "changed_bytes": diff_cnt,
            "change_ratio": ratio,
            "entropy_a": ent_a,
            "entropy_b": ent_b,
            "entropy_delta": ent_delta,
            "class_a": cls_a,
            "class_b": cls_b,
            "status": status,
        })

    # Merge contiguous changed blocks into hotspots
    hotspots: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for blk in blocks:
        if blk["status"] == "identical":
            if cur is not None:
                hotspots.append(cur)
                cur = None
            continue
        if cur is None:
            cur = {
                "start_offset": blk["offset"],
                "start_hex": blk["offset_hex"],
                "end_offset": blk["offset"] + max(blk["size_a"], blk["size_b"]),
                "block_count": 1,
                "changed_bytes": blk["changed_bytes"],
                "max_change_ratio": blk["change_ratio"],
                "max_entropy_delta": abs(blk["entropy_delta"]),
                "statuses": {blk["status"]},
            }
        else:
            cur["end_offset"] = blk["offset"] + max(blk["size_a"], blk["size_b"])
            cur["block_count"] += 1
            cur["changed_bytes"] += blk["changed_bytes"]
            cur["max_change_ratio"] = max(cur["max_change_ratio"], blk["change_ratio"])
            cur["max_entropy_delta"] = max(cur["max_entropy_delta"], abs(blk["entropy_delta"]))
            cur["statuses"].add(blk["status"])
    if cur is not None:
        hotspots.append(cur)

    for hs in hotspots:
        s_off = hs["start_offset"]
        e_off = hs["end_offset"]
        hs["end_hex"] = f"0x{e_off:08X}"
        hs["span_bytes"] = e_off - s_off
        hs["statuses"] = sorted(hs["statuses"])
        # Locate first changed byte inside hotspot for compact preview
        first_diff = s_off
        for p in range(s_off, min(e_off, max(len(img_a), len(img_b)))):
            ba = img_a[p] if p < len(img_a) else None
            bb = img_b[p] if p < len(img_b) else None
            if ba != bb:
                first_diff = p
                break
        slice_a = img_a[first_diff : first_diff + 24]
        slice_b = img_b[first_diff : first_diff + 24]
        hs["first_diff_hex"] = f"0x{first_diff:08X}"
        hs["sample_before_hex"] = slice_a.hex()
        hs["sample_after_hex"] = slice_b.hex()
        hs["sample_before_ascii"] = _safe_ascii(slice_a)
        hs["sample_after_ascii"] = _safe_ascii(slice_b)
    hotspots.sort(key=lambda h: (-h["changed_bytes"], h["start_offset"]))

    # Entropy delta zones (encrypted / compressed / padding structural shifts)
    entropy_zones: list[dict[str, Any]] = []
    for blk in blocks:
        abs_ed = abs(blk["entropy_delta"])
        ca_cls, cb_cls = blk["class_a"], blk["class_b"]
        is_high_ent_change = (
            blk["changed_bytes"] > 0
            and (ca_cls == "compressed_or_encrypted" or cb_cls == "compressed_or_encrypted")
        )
        if abs_ed < entropy_threshold and not is_high_ent_change:
            continue
        if ca_cls != "compressed_or_encrypted" and cb_cls == "compressed_or_encrypted":
            transition = "plaintext_to_encrypted_or_compressed"
            severity = "high"
        elif ca_cls == "compressed_or_encrypted" and cb_cls != "compressed_or_encrypted":
            transition = "encrypted_or_compressed_to_plaintext"
            severity = "high"
        elif ca_cls == "compressed_or_encrypted" and cb_cls == "compressed_or_encrypted":
            transition = "high_entropy_payload_changed"
            severity = "high"
        elif ca_cls == "erased_or_zero_padding" and cb_cls != "erased_or_zero_padding":
            transition = "padding_to_active"
            severity = "medium"
        elif ca_cls != "erased_or_zero_padding" and cb_cls == "erased_or_zero_padding":
            transition = "active_to_padding"
            severity = "medium"
        else:
            transition = "entropy_shift"
            severity = "medium" if abs_ed >= 1.5 else "low"
        entropy_zones.append({
            "offset_hex": blk["offset_hex"],
            "size_bytes": max(blk["size_a"], blk["size_b"]),
            "entropy_a": blk["entropy_a"],
            "entropy_b": blk["entropy_b"],
            "entropy_delta": blk["entropy_delta"],
            "class_a": ca_cls,
            "class_b": cb_cls,
            "transition": transition,
            "severity": severity,
        })

    # Strings, protocol constants, crypto tables, RTOS, signatures
    str_a = _extract_image_strings(img_a)
    str_b = _extract_image_strings(img_b)
    strings_added = sorted(str_b - str_a)
    strings_removed = sorted(str_a - str_b)

    pc_a = _extract_protocol_constants(str_a)
    pc_b = _extract_protocol_constants(str_b)
    proto_added = {k: sorted(pc_b[k] - pc_a[k])[:30] for k in pc_a if pc_b[k] - pc_a[k]}
    proto_removed = {k: sorted(pc_a[k] - pc_b[k])[:30] for k in pc_a if pc_a[k] - pc_b[k]}

    cry_a = {c["algorithm"] for c in scan_crypto_artifacts(img_a)}
    cry_b = {c["algorithm"] for c in scan_crypto_artifacts(img_b)}

    rtos_a = {r["name"] for r in detect_rtos_and_middleware(img_a)}
    rtos_b = {r["name"] for r in detect_rtos_and_middleware(img_b)}

    sig_a = {s["signature"] for s in scan_embedded_signatures(img_a)}
    sig_b = {s["signature"] for s in scan_embedded_signatures(img_b)}

    vector_diff = _diff_cortex_m_vectors(img_a, img_b, fw_a["load_base"], fw_b["load_base"])
    esp_diff = _diff_esp_idf(img_a, img_b)
    elf_sec_diff = _diff_elf_sections(fw_a["elf_sections"], fw_b["elf_sections"])

    similarity = round(1.0 - (total_changed_bytes / max(1, max_len)), 4)

    result: dict[str, Any] = {
        "firmware_a": {
            "path": fw_a["path"],
            "name": fw_a["name"],
            "format": fw_a["format"],
            "sha256": fw_a["sha256"],
            "raw_size": fw_a["raw_size"],
            "image_size": len(img_a),
            "load_base": hex(fw_a["load_base"]) if fw_a["load_base"] is not None else None,
            "overall_entropy": shannon_entropy(img_a),
        },
        "firmware_b": {
            "path": fw_b["path"],
            "name": fw_b["name"],
            "format": fw_b["format"],
            "sha256": fw_b["sha256"],
            "raw_size": fw_b["raw_size"],
            "image_size": len(img_b),
            "load_base": hex(fw_b["load_base"]) if fw_b["load_base"] is not None else None,
            "overall_entropy": shannon_entropy(img_b),
        },
        "summary": {
            "identical": identical,
            "size_delta_bytes": len(img_b) - len(img_a),
            "min_image_bytes": min_len,
            "max_image_bytes": max_len,
            "total_changed_bytes": total_changed_bytes,
            "similarity_ratio": similarity,
            "block_size": eff_block,
            "total_blocks": len(blocks),
            "changed_blocks": sum(1 for b in blocks if b["status"] != "identical"),
            "hotspot_count": len(hotspots),
            "entropy_delta_zone_count": len(entropy_zones),
            "strings_added_count": len(strings_added),
            "strings_removed_count": len(strings_removed),
            "vector_slots_changed": vector_diff.get("changed_count", 0),
        },
        "block_heatmap": blocks,
        "hotspots": hotspots[:30],
        "entropy_delta_zones": entropy_zones[:40],
        "vector_table_diff": vector_diff,
        "esp_idf_diff": esp_diff,
        "elf_sections_changed": elf_sec_diff,
        "strings_added": strings_added[:80],
        "strings_removed": strings_removed[:80],
        "protocol_constants_added": proto_added,
        "protocol_constants_removed": proto_removed,
        "crypto_added": sorted(cry_b - cry_a),
        "crypto_removed": sorted(cry_a - cry_b),
        "rtos_middleware_added": sorted(rtos_b - rtos_a),
        "rtos_middleware_removed": sorted(rtos_a - rtos_b),
        "signatures_added": sorted(sig_b - sig_a),
        "signatures_removed": sorted(sig_a - sig_b),
    }

    if out_html is not None:
        hp = Path(out_html).resolve()
        hp.parent.mkdir(parents=True, exist_ok=True)
        hp.write_text(render_fw_diff_html(result), encoding="utf-8", newline="\n")
        result["html_report"] = str(hp)

    return result


def _render_heatmap_svg(blocks: list[dict[str, Any]]) -> str:
    if not blocks:
        return (
            '<svg viewBox="0 0 760 72" width="100%" height="72" xmlns="http://www.w3.org/2000/svg">'
            '<rect width="760" height="72" rx="8" fill="#f8fafc" stroke="#e2e8f0"/>'
            '<text x="16" y="40" fill="#64748b" font-size="12">Empty firmware image.</text></svg>'
        )
    w, h = 760, 108
    pad_x = 18
    usable_w = w - 2 * pad_x
    bw = usable_w / len(blocks)
    color_map = {
        "identical": "#cbd5e1",
        "patched": "#38bdf8",
        "modified": "#f59e0b",
        "rewritten": "#dc2626",
        "added": "#7c3aed",
        "removed": "#475569",
    }
    rects: list[str] = []
    for idx, blk in enumerate(blocks):
        x = pad_x + idx * bw
        col = color_map.get(blk["status"], "#94a3b8")
        tip = (
            f"{blk['offset_hex']} [{blk['status']}] changed={blk['changed_bytes']}B "
            f"({blk['change_ratio'] * 100:.1f}%) ent {blk['entropy_a']:.2f}->{blk['entropy_b']:.2f}"
        )
        rects.append(
            f'<rect x="{x:.2f}" y="26" width="{max(1.5, bw - 0.8):.2f}" height="42" fill="{col}" rx="2">'
            f"<title>{_defang_html(tip)}</title></rect>"
        )
    legend_items = [
        ("Identical", "#cbd5e1"),
        ("Patched", "#38bdf8"),
        ("Modified", "#f59e0b"),
        ("Rewritten", "#dc2626"),
        ("Added", "#7c3aed"),
        ("Removed", "#475569"),
    ]
    leg_svg = []
    lx = float(pad_x)
    for lbl, col in legend_items:
        leg_svg.append(
            f'<rect x="{lx:.1f}" y="82" width="10" height="10" rx="2" fill="{col}"/>'
            f'<text x="{lx + 14:.1f}" y="91" fill="#475569" font-size="10.5" font-family="system-ui,sans-serif">{lbl}</text>'
        )
        lx += 116.0
    return (
        f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" xmlns="http://www.w3.org/2000/svg" '
        'role="img" aria-label="Firmware Block Diff Heatmap">'
        f'<rect width="{w}" height="{h}" rx="8" fill="#f8fafc" stroke="#e2e8f0"/>'
        f'<text x="{pad_x}" y="18" fill="#334155" font-size="11" font-weight="700" font-family="ui-monospace,monospace">'
        f"BLOCK-LEVEL CHANGE HEATMAP ({len(blocks)} blocks)</text>"
        + "".join(rects)
        + "".join(leg_svg)
        + "</svg>"
    )


def _render_entropy_dual_svg(blocks: list[dict[str, Any]], entropy_threshold: float = 0.75) -> str:
    if not blocks:
        return ""
    w, h = 760, 192
    pad_l, pad_r, pad_t, pad_b = 46, 18, 28, 30
    pw, ph = w - pad_l - pad_r, h - pad_t - pad_b
    n = len(blocks)
    step = pw / max(1, n)

    def _y(e: float) -> float:
        return pad_t + ph - (max(0.0, min(8.0, e)) / 8.0) * ph

    bands: list[str] = []
    pts_a: list[str] = []
    pts_b: list[str] = []
    for i, blk in enumerate(blocks):
        cx = pad_l + (i + 0.5) * step
        pts_a.append(f"{cx:.1f},{_y(float(blk['entropy_a'])):.1f}")
        pts_b.append(f"{cx:.1f},{_y(float(blk['entropy_b'])):.1f}")
        if abs(float(blk["entropy_delta"])) >= entropy_threshold:
            bx = pad_l + i * step
            col = "#fecaca" if float(blk["entropy_b"]) >= 7.2 else "#fde68a"
            bands.append(
                f'<rect x="{bx:.1f}" y="{pad_t}" width="{max(2.0, step):.1f}" height="{ph}" fill="{col}" opacity="0.55"/>'
            )

    grid = []
    for tick in (0, 2, 4, 6, 8):
        ty = _y(float(tick))
        grid.append(f'<line x1="{pad_l}" y1="{ty:.1f}" x2="{w - pad_r}" y2="{ty:.1f}" stroke="#e2e8f0"/>')
        grid.append(
            f'<text x="{pad_l - 8}" y="{ty + 4:.1f}" text-anchor="end" fill="#64748b" font-size="10" '
            f'font-family="ui-monospace,monospace">{tick}</text>'
        )

    return (
        f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" xmlns="http://www.w3.org/2000/svg" '
        'role="img" aria-label="Dual-Version Firmware Entropy Comparison">'
        f'<rect width="{w}" height="{h}" rx="8" fill="#f8fafc" stroke="#e2e8f0"/>'
        f'<text x="{pad_l}" y="18" fill="#334155" font-size="11" font-weight="700" font-family="ui-monospace,monospace">'
        "DUAL-VERSION SHANNON ENTROPY PROFILE (A dashed slate vs B solid teal)</text>"
        + "".join(grid)
        + "".join(bands)
        + f'<polyline fill="none" stroke="#64748b" stroke-width="1.8" stroke-dasharray="4,3" points="{" ".join(pts_a)}"/>'
        + f'<polyline fill="none" stroke="#0f766e" stroke-width="2.2" points="{" ".join(pts_b)}"/>'
        + "</svg>"
    )


def render_fw_diff_html(report: dict[str, Any]) -> str:
    """Render a zero-CDN single-file offline HTML+SVG firmware diff archive."""
    fa = report["firmware_a"]
    fb = report["firmware_b"]
    s = report["summary"]
    heatmap_svg = _render_heatmap_svg(report.get("block_heatmap") or [])
    entropy_svg = _render_entropy_dual_svg(report.get("block_heatmap") or [])

    verdict = "IDENTICAL" if s["identical"] else f"SIMILARITY {s['similarity_ratio'] * 100:.1f}%"
    badge_bg = "#dcfce7" if s["identical"] else "#fef3c7"
    badge_fg = "#166534" if s["identical"] else "#92400e"

    ez_rows = "".join(
        f"<tr><td class='mono'>{_defang_html(z['offset_hex'])}</td>"
        f"<td class='mono'>{z['size_bytes']:,}</td>"
        f"<td class='mono'>{z['entropy_a']:.2f} &rarr; {z['entropy_b']:.2f} ({z['entropy_delta']:+.2f})</td>"
        f"<td class='mono'>{_defang_html(z['transition'])}</td>"
        f"<td><span class='pill pill-{_defang_html(z['severity'])}'>{_defang_html(z['severity'].upper())}</span></td></tr>"
        for z in report.get("entropy_delta_zones") or []
    )

    vt = report.get("vector_table_diff") or {}
    vt_rows = "".join(
        f"<tr><td class='mono'>{c['slot']}</td><td class='mono'>{_defang_html(c['name'])}</td>"
        f"<td class='mono'>{_defang_html(c['addr_a'] or 'N/A')}</td>"
        f"<td class='mono'>{_defang_html(c['addr_b'] or 'N/A')}</td>"
        f"<td class='mono'>{c['delta']:+d}</td></tr>"
        if c.get("delta") is not None
        else f"<tr><td class='mono'>{c['slot']}</td><td class='mono'>{_defang_html(c['name'])}</td>"
        f"<td class='mono'>{_defang_html(c['addr_a'] or 'N/A')}</td>"
        f"<td class='mono'>{_defang_html(c['addr_b'] or 'N/A')}</td><td class='mono'>n/a</td></tr>"
        for c in vt.get("changed_slots") or []
    )

    hs_rows = "".join(
        f"<tr><td class='mono'>{_defang_html(h['start_hex'])}..{_defang_html(h['end_hex'])}</td>"
        f"<td class='mono'>{h['changed_bytes']:,} / {h['span_bytes']:,} B</td>"
        f"<td class='mono'>{_defang_html(','.join(h['statuses']))}</td>"
        f"<td class='mono'>{_defang_html(h['sample_before_hex'][:24])} &rarr; {_defang_html(h['sample_after_hex'][:24])}</td></tr>"
        for h in (report.get("hotspots") or [])[:15]
    )

    add_str_li = "".join(f"<li class='mono'>+ {_defang_html(x)}</li>" for x in (report.get("strings_added") or [])[:30])
    rem_str_li = "".join(f"<li class='mono'>- {_defang_html(x)}</li>" for x in (report.get("strings_removed") or [])[:30])

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Firmware Structural Diff — {_defang_html(fa['name'])} vs {_defang_html(fb['name'])}</title>
  <style>
    *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{ font-family: "Segoe UI", system-ui, sans-serif; background: #f8fafc; color: #0f172a; line-height: 1.5; padding: 24px 16px 48px; }}
    .wrap {{ max-width: 1140px; margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }}
    .hero, .card {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 18px; }}
    .hero {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }}
    h1 {{ font-size: 20px; font-weight: 700; }}
    h2 {{ font-size: 15px; font-weight: 700; margin-bottom: 10px; color: #1e293b; }}
    .sub {{ font-size: 13px; color: #475569; margin-top: 4px; }}
    .badge {{ padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 700; background: {badge_bg}; color: {badge_fg}; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(165px, 1fr)); gap: 12px; }}
    .kpi {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 13px; }}
    .kpi-lbl {{ font-size: 11px; color: #64748b; text-transform: uppercase; letter-spacing: 0.04em; }}
    .kpi-val {{ font-size: 20px; font-weight: 700; margin-top: 4px; font-family: ui-monospace, Consolas, monospace; }}
    .mono {{ font-family: ui-monospace, Consolas, monospace; }}
    .muted {{ color: #64748b; font-size: 13px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
    th, td {{ text-align: left; padding: 7px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
    th {{ background: #f1f5f9; color: #334155; font-weight: 600; }}
    .pill {{ padding: 2px 7px; border-radius: 4px; font-size: 10.5px; font-weight: 700; }}
    .pill-high {{ background: #fee2e2; color: #991b1b; }}
    .pill-medium {{ background: #fef3c7; color: #92400e; }}
    .pill-low {{ background: #e0f2fe; color: #075985; }}
    .grid2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 14px; }}
    ul.slist {{ max-height: 240px; overflow: auto; list-style: none; font-size: 12px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 8px 10px; }}
    ul.slist li {{ padding: 2px 0; word-break: break-all; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header class="hero">
      <div>
        <h1>Firmware Structural Diff Archive</h1>
        <div class="sub"><span class="mono">{_defang_html(fa['name'])}</span> ({_defang_html(fa['format'])}, {fa['image_size']:,} B) &rarr; <span class="mono">{_defang_html(fb['name'])}</span> ({_defang_html(fb['format'])}, {fb['image_size']:,} B) &middot; Zero-CDN Offline Dossier</div>
      </div>
      <span class="badge">{verdict}</span>
    </header>
    <div class="kpis">
      <div class="kpi"><div class="kpi-lbl">Size Delta</div><div class="kpi-val">{s['size_delta_bytes']:+,} B</div></div>
      <div class="kpi"><div class="kpi-lbl">Changed Bytes</div><div class="kpi-val">{s['total_changed_bytes']:,} B</div></div>
      <div class="kpi"><div class="kpi-lbl">Change Hotspots</div><div class="kpi-val">{s['hotspot_count']}</div></div>
      <div class="kpi"><div class="kpi-lbl">Entropy Shift Zones</div><div class="kpi-val">{s['entropy_delta_zone_count']}</div></div>
      <div class="kpi"><div class="kpi-lbl">Vector Table Changes</div><div class="kpi-val">{s['vector_slots_changed']}</div></div>
    </div>
    <section class="card">
      <h2>Block-Level Diff Heatmap &amp; Entropy Comparison</h2>
      <div style="display:flex;flex-direction:column;gap:12px;">
        {heatmap_svg}
        {entropy_svg}
      </div>
    </section>
    <section class="card">
      <h2>Entropy Delta Zones (Encrypted / Compressed / Structural Shifts)</h2>
      {f"<table><thead><tr><th>Offset</th><th>Size (B)</th><th>Entropy A &rarr; B</th><th>Transition</th><th>Severity</th></tr></thead><tbody>{ez_rows}</tbody></table>" if ez_rows else "<p class='muted'>No significant entropy shift zones detected.</p>"}
    </section>
    <section class="card">
      <h2>ARM Cortex-M Vector Table Delta</h2>
      {f"<table><thead><tr><th>Slot</th><th>Handler</th><th>Version A</th><th>Version B</th><th>Delta</th></tr></thead><tbody>{vt_rows}</tbody></table>" if vt_rows else "<p class='muted'>No Cortex-M vector table changes detected.</p>"}
    </section>
    <section class="card">
      <h2>Top Contiguous Change Hotspots</h2>
      {f"<table><thead><tr><th>Range</th><th>Changed / Span</th><th>Status</th><th>First Diff Preview (hex)</th></tr></thead><tbody>{hs_rows}</tbody></table>" if hs_rows else "<p class='muted'>No change hotspots detected.</p>"}
    </section>
    <section class="card">
      <h2>Strings &amp; Protocol Constants Delta</h2>
      <div class="grid2">
        <div>
          <div class="muted" style="margin-bottom:6px;">Added Strings ({s['strings_added_count']})</div>
          <ul class="slist">{add_str_li or '<li class="muted">None</li>'}</ul>
        </div>
        <div>
          <div class="muted" style="margin-bottom:6px;">Removed Strings ({s['strings_removed_count']})</div>
          <ul class="slist">{rem_str_li or '<li class="muted">None</li>'}</ul>
        </div>
      </div>
    </section>
  </div>
</body>
</html>
"""
