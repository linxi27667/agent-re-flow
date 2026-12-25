"""Zero-dependency PE32/PE32+ string xref scanner, Win32 .rsrc parser, and container fingerprinter.

Designed for authorized software interoperability, desktop GUI WM_COMMAND automation,
proprietary project-format triage, and defensive auditing — with zero hardcoded secrets.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

from agent_re_flow.binary_parser import shannon_entropy

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_DIRECTORY_ENTRY_RESOURCE = 2

RT_MENU = 4
RT_DIALOG = 5
RT_STRING = 6

_KNOWN_RESOURCE_TYPES: dict[int, str] = {
    1: "RT_CURSOR",
    2: "RT_BITMAP",
    3: "RT_ICON",
    4: "RT_MENU",
    5: "RT_DIALOG",
    6: "RT_STRING",
    7: "RT_FONTDIR",
    8: "RT_FONT",
    9: "RT_ACCELERATOR",
    10: "RT_RCDATA",
    11: "RT_MESSAGETABLE",
    12: "RT_GROUP_CURSOR",
    14: "RT_GROUP_ICON",
    16: "RT_VERSION",
    24: "RT_MANIFEST",
}


def _parse_pe_layout(data: bytes) -> dict[str, Any]:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return {"valid": False, "error": "Missing MZ header"}
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return {"valid": False, "error": "Missing PE signature"}

    coff_off = e_lfanew + 4
    machine, num_sections, _ts, _psym, _nsym, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    opt_off = coff_off + 20
    if opt_off + opt_size > len(data) or opt_size < 0x60:
        return {"valid": False, "error": "Truncated PE optional header"}

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x10B:
        is_pe64 = False
        image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
        num_rva = struct.unpack_from("<I", data, opt_off + 92)[0]
        dd_off = opt_off + 96
    elif magic == 0x20B:
        is_pe64 = True
        if opt_size < 0x70:
            return {"valid": False, "error": "Truncated PE32+ optional header"}
        image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        num_rva = struct.unpack_from("<I", data, opt_off + 108)[0]
        dd_off = opt_off + 112
    else:
        return {"valid": False, "error": f"Unknown PE optional magic: {hex(magic)}"}

    data_dirs: list[tuple[int, int]] = []
    for idx in range(min(num_rva, 16)):
        entry_off = dd_off + idx * 8
        if entry_off + 8 <= len(data):
            data_dirs.append(struct.unpack_from("<II", data, entry_off))
        else:
            data_dirs.append((0, 0))

    sec_off = opt_off + opt_size
    sections: list[dict[str, Any]] = []
    for i in range(num_sections):
        so = sec_off + i * 40
        if so + 40 > len(data):
            break
        raw_name, vsize, va, raw_size, raw_off, _pr, _pl, _nr, _nl, flags = struct.unpack_from(
            "<8sIIIIIIHHI", data, so
        )
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        sections.append(
            {
                "name": name,
                "virtual_size": vsize,
                "virtual_address": va,
                "raw_size": raw_size,
                "raw_offset": raw_off,
                "flags": flags,
                "executable": bool(flags & IMAGE_SCN_MEM_EXECUTE),
            }
        )

    return {
        "valid": True,
        "machine": hex(machine),
        "is_pe64": is_pe64,
        "image_base": image_base,
        "data_dirs": data_dirs,
        "sections": sections,
    }


def _file_off_to_rva(offset: int, sections: list[dict[str, Any]]) -> int | None:
    for sec in sections:
        rs = sec["raw_size"]
        ro = sec["raw_offset"]
        if ro <= offset < ro + rs:
            return sec["virtual_address"] + (offset - ro)
    return None


def _rva_to_file_off(rva: int, sections: list[dict[str, Any]]) -> int | None:
    for sec in sections:
        va = sec["virtual_address"]
        span = max(sec["virtual_size"], sec["raw_size"])
        if va <= rva < va + span:
            fo = sec["raw_offset"] + (rva - va)
            if fo < sec["raw_offset"] + sec["raw_size"]:
                return fo
    return None


def _find_nearby_calls(sec_bytes: bytes, idx: int, sec_va: int, window: int = 32) -> list[str]:
    calls: list[str] = []
    lo = max(0, idx - 8)
    hi = min(len(sec_bytes) - 5, idx + window)
    for pos in range(lo, hi + 1):
        if sec_bytes[pos] == 0xE8:
            rel = struct.unpack_from("<i", sec_bytes, pos + 1)[0]
            target_va = sec_va + pos + 5 + rel
            if target_va > 0:
                calls.append(hex(target_va))
            if len(calls) >= 4:
                break
    return calls


def _scan_x86_va_xrefs(
    sec_bytes: bytes, sec_va: int, target_va: int, max_per_target: int
) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    if target_va > 0xFFFFFFFF:
        return hits
    imm = struct.pack("<I", target_va)
    pos = 0
    while len(hits) < max_per_target:
        idx = sec_bytes.find(imm, pos)
        if idx == -1:
            break
        prev = sec_bytes[idx - 1] if idx > 0 else -1
        if prev == 0x68:
            kind = "push_imm32"
            ins_off = idx - 1
        elif 0xB8 <= prev <= 0xBF:
            kind = "mov_reg_imm32"
            ins_off = idx - 1
        elif prev in (0xC7, 0x05, 0x15, 0x25, 0x35, 0x3D):
            kind = "imm32_operand"
            ins_off = idx - 1
        else:
            kind = "raw_va32"
            ins_off = idx
        hits.append(
            {
                "kind": kind,
                "insn_va": hex(sec_va + ins_off),
                "target_va": hex(target_va),
                "nearby_calls": _find_nearby_calls(sec_bytes, ins_off, sec_va),
            }
        )
        pos = idx + 1
    return hits


def _scan_x64_rip_lea_xrefs(
    sec_bytes: bytes, sec_va: int, target_va: int, max_per_target: int
) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    limit = len(sec_bytes) - 7
    if limit <= 0:
        return hits
    # Fast byte-prefix scan over REX.W LEA reg, [rip + disp32] (48/4C 8D modrm)
    for prefix in (b"\x48\x8d", b"\x4c\x8d"):
        pos = 0
        while len(hits) < max_per_target:
            idx = sec_bytes.find(prefix, pos)
            if idx == -1 or idx > limit:
                break
            modrm = sec_bytes[idx + 2]
            if (modrm & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", sec_bytes, idx + 3)[0]
                if sec_va + idx + 7 + disp == target_va:
                    hits.append(
                        {
                            "kind": "lea_rip_rel",
                            "insn_va": hex(sec_va + idx),
                            "target_va": hex(target_va),
                            "nearby_calls": _find_nearby_calls(sec_bytes, idx, sec_va),
                        }
                    )
            pos = idx + 1
        if len(hits) >= max_per_target:
            break
    return hits


def find_pe_string_xrefs(
    path: str | Path,
    needle: str,
    *,
    encoding: str = "ascii",
    max_hits: int = 30,
) -> dict[str, Any]:
    """Locate ASCII/UTF-16LE string VAs in a PE32/PE32+ binary and find code xrefs."""
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"PE file not found: {p}")
    if not needle:
        raise ValueError("needle must be non-empty")

    data = p.read_bytes()
    pe = _parse_pe_layout(data)
    if not pe["valid"]:
        return {"ok": False, "target": str(p), "error": pe["error"]}

    enc_norm = encoding.lower().replace("-", "")
    if enc_norm in ("utf16", "utf16le", "wide"):
        needle_bytes = needle.encode("utf-16le")
        enc_label = "utf-16le"
    else:
        needle_bytes = needle.encode("utf-8")
        enc_label = "ascii"

    sections = pe["sections"]
    image_base = pe["image_base"]
    string_hits: list[dict[str, Any]] = []
    pos = 0
    while len(string_hits) < max_hits:
        idx = data.find(needle_bytes, pos)
        if idx == -1:
            break
        rva = _file_off_to_rva(idx, sections)
        if rva is not None:
            string_hits.append(
                {
                    "file_offset": hex(idx),
                    "rva": hex(rva),
                    "va": hex(image_base + rva),
                    "va_int": image_base + rva,
                }
            )
        pos = idx + max(1, len(needle_bytes))

    exec_sections = [
        sec for sec in sections if sec["executable"] and sec["raw_offset"] + sec["raw_size"] <= len(data)
    ]
    xrefs: list[dict[str, Any]] = []
    for sh in string_hits:
        if len(xrefs) >= max_hits:
            break
        tva = sh["va_int"]
        remaining = max_hits - len(xrefs)
        for sec in exec_sections:
            sec_bytes = data[sec["raw_offset"] : sec["raw_offset"] + sec["raw_size"]]
            sec_va = image_base + sec["virtual_address"]
            if pe["is_pe64"]:
                found = _scan_x64_rip_lea_xrefs(sec_bytes, sec_va, tva, remaining)
            else:
                found = _scan_x86_va_xrefs(sec_bytes, sec_va, tva, remaining)
            for item in found:
                item["section"] = sec["name"]
                xrefs.append(item)
                if len(xrefs) >= max_hits:
                    break
            if len(xrefs) >= max_hits:
                break

    for sh in string_hits:
        sh.pop("va_int", None)

    return {
        "ok": True,
        "target": str(p),
        "arch": "pe32+" if pe["is_pe64"] else "pe32",
        "image_base": hex(image_base),
        "needle": needle,
        "encoding": enc_label,
        "string_hits": string_hits,
        "xref_count": len(xrefs),
        "xrefs": xrefs,
    }


def _read_utf16z(buf: bytes, off: int) -> tuple[str, int]:
    pos = off
    while pos + 2 <= len(buf):
        ch = struct.unpack_from("<H", buf, pos)[0]
        pos += 2
        if ch == 0:
            return buf[off : pos - 2].decode("utf-16le", errors="replace"), pos
    return buf[off:].decode("utf-16le", errors="replace"), len(buf)


def _read_res_id_or_str(buf: bytes, off: int) -> tuple[str, int]:
    if off + 2 > len(buf):
        return "", len(buf)
    first = struct.unpack_from("<H", buf, off)[0]
    if first == 0x0000:
        return "", off + 2
    if first == 0xFFFF:
        if off + 4 > len(buf):
            return "", len(buf)
        return str(struct.unpack_from("<H", buf, off + 2)[0]), off + 4
    return _read_utf16z(buf, off)


def _align4(off: int) -> int:
    return (off + 3) & ~3


def _parse_menu_resource(buf: bytes, res_id: str, max_items: int) -> list[dict[str, Any]]:
    if len(buf) < 4:
        return []
    version, hdr_size = struct.unpack_from("<HH", buf, 0)
    pos = 4 + hdr_size
    items: list[dict[str, Any]] = []
    if version == 0:
        # Standard RT_MENU
        depth = 0
        while pos + 2 <= len(buf) and len(items) < max_items:
            flags = struct.unpack_from("<H", buf, pos)[0]
            pos += 2
            is_popup = bool(flags & 0x0010)
            is_end = bool(flags & 0x0080)
            cmd_id = None
            if not is_popup:
                if pos + 2 > len(buf):
                    break
                cmd_id = struct.unpack_from("<H", buf, pos)[0]
                pos += 2
            label, pos = _read_utf16z(buf, pos)
            clean_label = label.replace("&", "").strip()
            if clean_label or (cmd_id is not None and cmd_id != 0):
                items.append(
                    {
                        "resource_id": res_id,
                        "kind": "popup" if is_popup else "command",
                        "command_id": cmd_id,
                        "label": clean_label,
                        "depth": depth,
                    }
                )
            if is_popup:
                depth += 1
            elif is_end and depth > 0:
                depth -= 1
    elif version == 1:
        # MENUEX
        if pos + 4 > len(buf):
            return []
        pos = _align4(pos)
        depth = 0
        while pos + 14 <= len(buf) and len(items) < max_items:
            _typ, _state, menu_id, bres = struct.unpack_from("<IIIH", buf, pos)
            pos += 14
            label, pos = _read_utf16z(buf, pos)
            pos = _align4(pos)
            is_popup = bool(bres & 0x01)
            is_end = bool(bres & 0x80)
            if is_popup and pos + 4 <= len(buf):
                pos += 4  # dwHelpId
            clean_label = label.replace("&", "").strip()
            if clean_label or menu_id != 0:
                items.append(
                    {
                        "resource_id": res_id,
                        "kind": "popup" if is_popup else "command",
                        "command_id": None if is_popup else menu_id,
                        "label": clean_label,
                        "depth": depth,
                    }
                )
            if is_popup:
                depth += 1
            elif is_end and depth > 0:
                depth -= 1
    return items


def _parse_dialog_resource(buf: bytes, res_id: str, max_controls: int = 80) -> dict[str, Any] | None:
    if len(buf) < 18:
        return None
    w0, w1 = struct.unpack_from("<HH", buf, 0)
    is_ex = w0 == 1 and w1 == 0xFFFF
    if is_ex:
        if len(buf) < 26:
            return None
        _ver, _sig, _help_id, _ex_style, _style, cdit, _x, _y, cx, cy = struct.unpack_from(
            "<HHIIIHHHHH", buf, 0
        )
        pos = 26
    else:
        _style, _ex_style, cdit, _x, _y, cx, cy = struct.unpack_from("<IIHHHHH", buf, 0)
        pos = 18

    _menu, pos = _read_res_id_or_str(buf, pos)
    _cls, pos = _read_res_id_or_str(buf, pos)
    title, pos = _read_utf16z(buf, pos)

    if is_ex:
        style = struct.unpack_from("<I", buf, 12)[0]
    else:
        style = struct.unpack_from("<I", buf, 0)[0]
    if style & 0x40:  # DS_SETFONT
        if pos + 2 <= len(buf):
            pos += 2  # point size
            if is_ex and pos + 4 <= len(buf):
                pos += 4  # weight + italic + charset
            _font, pos = _read_utf16z(buf, pos)

    controls: list[dict[str, Any]] = []
    for _ in range(min(cdit, max_controls)):
        pos = _align4(pos)
        if is_ex:
            if pos + 24 > len(buf):
                break
            _hc, _ec, _sc, _ix, _iy, _icx, _icy, ctrl_id = struct.unpack_from("<IIIhhhhI", buf, pos)
            pos += 24
        else:
            if pos + 18 > len(buf):
                break
            _sc, _ec, _ix, _iy, _icx, _icy, ctrl_id = struct.unpack_from("<IIhhhhH", buf, pos)
            pos += 18
        ctrl_cls, pos = _read_res_id_or_str(buf, pos)
        ctrl_txt, pos = _read_res_id_or_str(buf, pos)
        if pos + 2 > len(buf):
            break
        extra_len = struct.unpack_from("<H", buf, pos)[0]
        pos += 2 + extra_len
        controls.append({"id": ctrl_id, "class": ctrl_cls, "text": ctrl_txt.replace("&", "").strip()})

    return {
        "resource_id": res_id,
        "title": title.strip(),
        "size": [cx, cy],
        "extended": is_ex,
        "control_count": cdit,
        "controls": controls,
    }


def _parse_string_table(buf: bytes, block_id: int) -> list[dict[str, Any]]:
    base_id = (block_id - 1) * 16
    pos = 0
    out: list[dict[str, Any]] = []
    for i in range(16):
        if pos + 2 > len(buf):
            break
        slen = struct.unpack_from("<H", buf, pos)[0]
        pos += 2
        byte_len = slen * 2
        if pos + byte_len > len(buf):
            break
        if slen > 0:
            text = buf[pos : pos + byte_len].decode("utf-16le", errors="replace").strip()
            if text:
                out.append({"id": base_id + i, "text": text[:200]})
        pos += byte_len
    return out


def _read_rsrc_dir_entries(
    data: bytes, rsrc_fo: int, dir_rel_off: int, rsrc_size: int
) -> list[tuple[int | str, bool, int]]:
    off = rsrc_fo + dir_rel_off
    if dir_rel_off < 0 or dir_rel_off + 16 > rsrc_size or off + 16 > len(data):
        return []
    _chars, _ts, _maj, _min, n_named, n_id = struct.unpack_from("<IIHHHH", data, off)
    entries: list[tuple[int | str, bool, int]] = []
    ep = off + 16
    for _ in range(n_named + n_id):
        if ep + 8 > len(data):
            break
        name_or_id, data_or_sub = struct.unpack_from("<II", data, ep)
        ep += 8
        if name_or_id & 0x80000000:
            str_rel = name_or_id & 0x7FFFFFFF
            str_off = rsrc_fo + str_rel
            if str_off + 2 <= len(data):
                slen = struct.unpack_from("<H", data, str_off)[0]
                key: int | str = data[str_off + 2 : str_off + 2 + slen * 2].decode(
                    "utf-16le", errors="replace"
                )
            else:
                key = "?"
        else:
            key = name_or_id
        is_dir = bool(data_or_sub & 0x80000000)
        rel = data_or_sub & 0x7FFFFFFF
        entries.append((key, is_dir, rel))
    return entries


def extract_pe_resources(path: str | Path, *, max_items: int = 200) -> dict[str, Any]:
    """Extract Win32 .rsrc menus (WM_COMMAND IDs), dialogs, and string table entries."""
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"PE file not found: {p}")

    data = p.read_bytes()
    pe = _parse_pe_layout(data)
    if not pe["valid"]:
        return {"ok": False, "target": str(p), "error": pe["error"]}

    if len(pe["data_dirs"]) <= IMAGE_DIRECTORY_ENTRY_RESOURCE:
        return {"ok": True, "target": str(p), "has_rsrc": False, "menus": [], "dialogs": [], "strings": []}

    rsrc_rva, rsrc_size = pe["data_dirs"][IMAGE_DIRECTORY_ENTRY_RESOURCE]
    if rsrc_rva == 0 or rsrc_size == 0:
        return {"ok": True, "target": str(p), "has_rsrc": False, "menus": [], "dialogs": [], "strings": []}

    rsrc_fo = _rva_to_file_off(rsrc_rva, pe["sections"])
    if rsrc_fo is None or rsrc_fo >= len(data):
        return {"ok": False, "target": str(p), "error": f"Unable to map .rsrc RVA {hex(rsrc_rva)}"}

    effective_size = min(rsrc_size, len(data) - rsrc_fo)
    type_counts: dict[str, int] = {}
    menus: list[dict[str, Any]] = []
    dialogs: list[dict[str, Any]] = []
    strings: list[dict[str, Any]] = []

    def _read_leaf(data_entry_rel: int) -> bytes | None:
        de_off = rsrc_fo + data_entry_rel
        if data_entry_rel < 0 or de_off + 16 > len(data):
            return None
        leaf_rva, leaf_size, _cp, _res = struct.unpack_from("<IIII", data, de_off)
        leaf_fo = _rva_to_file_off(leaf_rva, pe["sections"])
        if leaf_fo is None or leaf_fo + leaf_size > len(data):
            return None
        return data[leaf_fo : leaf_fo + leaf_size]

    for rtype, is_dir1, rel1 in _read_rsrc_dir_entries(data, rsrc_fo, 0, effective_size):
        if not is_dir1:
            continue
        type_label = _KNOWN_RESOURCE_TYPES.get(rtype, str(rtype)) if isinstance(rtype, int) else rtype
        names = _read_rsrc_dir_entries(data, rsrc_fo, rel1, effective_size)
        type_counts[type_label] = len(names)
        for rname, is_dir2, rel2 in names:
            if not is_dir2:
                continue
            langs = _read_rsrc_dir_entries(data, rsrc_fo, rel2, effective_size)
            for _lang, is_dir3, rel3 in langs[:1]:
                if is_dir3:
                    continue
                leaf = _read_leaf(rel3)
                if not leaf:
                    continue
                if rtype == RT_MENU and len(menus) < max_items:
                    menus.extend(_parse_menu_resource(leaf, str(rname), max_items - len(menus)))
                elif rtype == RT_DIALOG and len(dialogs) < max_items:
                    dlg = _parse_dialog_resource(leaf, str(rname))
                    if dlg is not None:
                        dialogs.append(dlg)
                elif rtype == RT_STRING and isinstance(rname, int) and len(strings) < max_items:
                    remaining = max_items - len(strings)
                    strings.extend(_parse_string_table(leaf, rname)[:remaining])

    return {
        "ok": True,
        "target": str(p),
        "has_rsrc": True,
        "rsrc_rva": hex(rsrc_rva),
        "rsrc_size": rsrc_size,
        "resource_type_counts": type_counts,
        "menu_items_count": len(menus),
        "menus": menus,
        "dialogs_count": len(dialogs),
        "dialogs": dialogs,
        "strings_count": len(strings),
        "strings": strings,
    }


def inspect_container_blob(path: str | Path, *, block_size: int = 16) -> dict[str, Any]:
    """Fingerprint an unknown binary/project container (magic, entropy, alignment, hints)."""
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Container file not found: {p}")
    if block_size <= 0:
        raise ValueError("block_size must be positive")

    data = p.read_bytes()
    size = len(data)
    head = data[:32]
    magic_hex = head[:16].hex()
    magic_ascii = "".join(chr(b) if 32 <= b < 127 else "." for b in head[:16])
    entropy = shannon_entropy(data[: min(size, 262_144)])

    alignments = {}
    for hdr_off in (0, 4, 8, 12, 16, 24, 32):
        if size >= hdr_off:
            rem = size - hdr_off
            alignments[f"offset_{hdr_off}"] = {
                "payload_len": rem,
                "mod_block": rem % block_size,
                "aligned": (rem % block_size) == 0,
            }

    text_hint = "binary"
    if size > 0:
        sample = data[:4096]
        if sample.startswith((b"\xef\xbb\xbf", b"<?xml", b"{", b"[")):
            text_hint = "plaintext_utf8_markup"
        elif sample.startswith((b"\xff\xfe", b"\xfe\xff")):
            text_hint = "plaintext_utf16"
        else:
            printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
            if printable / len(sample) > 0.85:
                text_hint = "plaintext_ascii_like"
            else:
                try:
                    sample.decode("utf-8")
                    text_hint = "valid_utf8"
                except UnicodeDecodeError:
                    try:
                        decoded = sample.decode("gb18030")
                        if sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t") / max(1, len(decoded)) > 0.9:
                            text_hint = "possible_gb18030_text"
                    except UnicodeDecodeError:
                        pass

    hints: list[str] = []
    if entropy >= 7.8:
        hints.append("High entropy (>=7.8 bits/byte): likely encrypted ciphertext or strong compression.")
    elif entropy >= 7.1:
        hints.append("Elevated entropy (7.1-7.8): likely compressed payload or embedded media.")
    elif entropy <= 4.5:
        hints.append("Low entropy (<=4.5): likely structured plaintext, XML/JSON, or zero-padded tables.")

    aligned_hdrs = [k for k, v in alignments.items() if v["aligned"] and v["payload_len"] > 0]
    if aligned_hdrs and entropy >= 7.5:
        hints.append(
            f"Block-size {block_size} alignment matches {aligned_hdrs}: check for block cipher (e.g. AES-ECB/CBC)."
        )
    if text_hint == "possible_gb18030_text":
        hints.append("Sample decodes cleanly as GB18030; beware legacy gb2312 XML headers in Python ElementTree.")

    return {
        "target": str(p),
        "size_bytes": size,
        "magic_hex": magic_hex,
        "magic_ascii": magic_ascii,
        "entropy_bits_per_byte": entropy,
        "block_size": block_size,
        "alignments": alignments,
        "text_encoding_hint": text_hint,
        "hints": hints,
    }
