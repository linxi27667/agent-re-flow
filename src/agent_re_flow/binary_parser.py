"""Deterministic, zero-dependency binary and container triage parsers.

Supports PE/PE32+, ELF32/ELF64, Mach-O/Fat, Android APK/JAR/ZIP,
Electron ASAR archives, Intel HEX, UF2, PCAP captures, JavaScript/Web bundles,
and raw firmware blobs.
"""

from __future__ import annotations

import hashlib
import json
import math
import struct
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

PE_MACHINES: dict[int, str] = {
    0x014C: "x86 (i386)",
    0x8664: "x86_64 (AMD64)",
    0x01C0: "ARM",
    0x01C4: "ARMv7 Thumb-2",
    0xAA64: "ARM64 (AArch64)",
    0x5032: "RISC-V 32",
    0x5064: "RISC-V 64",
}

PE_SUBSYSTEMS: dict[int, str] = {
    1: "NATIVE",
    2: "WINDOWS_GUI",
    3: "WINDOWS_CUI",
    7: "POSIX_CUI",
    9: "WINDOWS_CE_GUI",
    10: "EFI_APPLICATION",
    11: "EFI_BOOT_SERVICE_DRIVER",
    12: "EFI_RUNTIME_DRIVER",
}

ELF_MACHINES: dict[int, str] = {
    3: "x86 (EM_386)",
    8: "MIPS",
    20: "PowerPC",
    40: "ARM (32-bit)",
    62: "x86_64 (EM_X86_64)",
    83: "AVR",
    94: "Xtensa (ESP8266/ESP32)",
    183: "AArch64 (ARM64)",
    243: "RISC-V",
}

ELF_TYPES: dict[int, str] = {
    0: "ET_NONE",
    1: "ET_REL",
    2: "ET_EXEC",
    3: "ET_DYN",
    4: "ET_CORE",
}

MACHO_CPUTYPES: dict[int, str] = {
    7: "x86",
    0x01000007: "x86_64",
    12: "ARM",
    0x0100000C: "ARM64",
}


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte (0.0 to 8.0)."""
    n = len(data)
    if n == 0:
        return 0.0
    counts = Counter(data)
    ent = 0.0
    for count in counts.values():
        p = count / n
        ent -= p * math.log2(p)
    return round(ent, 4)


def compute_hashes(data: bytes) -> dict[str, str]:
    """Return deterministic SHA-256, SHA-1, and MD5 digests."""
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
    }


def _read_cstr(data: bytes, offset: int, max_len: int = 256) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end == -1:
        end = min(len(data), offset + max_len)
    return data[offset:end].decode("utf-8", errors="replace")


def _rva_to_offset(rva: int, sections: list[dict[str, Any]]) -> int | None:
    for sec in sections:
        va = sec["virtual_address"]
        size = max(sec["virtual_size"], sec["raw_size"])
        if va <= rva < va + size:
            raw_off = sec["raw_offset"] + (rva - va)
            if raw_off < sec["raw_offset"] + sec["raw_size"]:
                return raw_off
    return None


def parse_pe(data: bytes) -> dict[str, Any]:
    """Parse Windows PE / PE32+ headers, sections, mitigations, imports, exports, and PDB leaks."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return {"valid": False, "error": "Missing MZ header"}
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return {"valid": False, "error": "Missing PE signature"}

    coff_off = e_lfanew + 4
    machine, num_sections, timestamp, _, _, opt_size, chars = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    opt_off = coff_off + 20
    if opt_off + 2 > len(data):
        return {"valid": False, "error": "Truncated optional header"}

    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    is_pe64 = opt_magic == 0x20B
    pe_format = "PE32+" if is_pe64 else ("PE32" if opt_magic == 0x10B else f"UNKNOWN(0x{opt_magic:x})")

    entry_rva = 0
    image_base = 0
    subsystem = 0
    dll_chars = 0
    data_dirs: list[tuple[int, int]] = []

    if is_pe64 and opt_off + 112 <= len(data):
        entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
        image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
        num_rvas = min(16, struct.unpack_from("<I", data, opt_off + 108)[0])
        dd_off = opt_off + 112
        for i in range(num_rvas):
            if dd_off + i * 8 + 8 <= len(data):
                data_dirs.append(struct.unpack_from("<II", data, dd_off + i * 8))
    elif not is_pe64 and opt_off + 96 <= len(data):
        entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
        image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
        subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
        num_rvas = min(16, struct.unpack_from("<I", data, opt_off + 92)[0])
        dd_off = opt_off + 96
        for i in range(num_rvas):
            if dd_off + i * 8 + 8 <= len(data):
                data_dirs.append(struct.unpack_from("<II", data, dd_off + i * 8))

    sec_off = opt_off + opt_size
    sections: list[dict[str, Any]] = []
    for i in range(min(num_sections, 96)):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        raw_name = data[off : off + 8].rstrip(b"\x00").decode("utf-8", errors="replace")
        vsize, va, rsize, roff, _, _, _, _, sflags = struct.unpack_from("<IIIIIIHHI", data, off + 8)
        sec_bytes = data[roff : min(len(data), roff + rsize)] if roff < len(data) else b""
        perms = ""
        if sflags & 0x40000000:
            perms += "R"
        if sflags & 0x80000000:
            perms += "W"
        if sflags & 0x20000000:
            perms += "X"
        sections.append(
            {
                "name": raw_name,
                "virtual_address": va,
                "virtual_size": vsize,
                "raw_offset": roff,
                "raw_size": rsize,
                "entropy": shannon_entropy(sec_bytes),
                "permissions": perms or "-",
                "rwx": ("R" in perms and "W" in perms and "X" in perms),
            }
        )

    # Parse Import Directory (index 1)
    imports: dict[str, list[str]] = {}
    if len(data_dirs) > 1 and data_dirs[1][0] != 0:
        imp_off = _rva_to_offset(data_dirs[1][0], sections)
        if imp_off is not None:
            idx = 0
            while imp_off + idx * 20 + 20 <= len(data) and idx < 256:
                orig_first_thunk, _, _, name_rva, first_thunk = struct.unpack_from(
                    "<IIIII", data, imp_off + idx * 20
                )
                if orig_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
                    break
                dll_off = _rva_to_offset(name_rva, sections)
                dll_name = _read_cstr(data, dll_off) if dll_off is not None else f"rva_0x{name_rva:x}"
                thunk_rva = orig_first_thunk or first_thunk
                thunk_off = _rva_to_offset(thunk_rva, sections)
                funcs: list[str] = []
                if thunk_off is not None:
                    step = 8 if is_pe64 else 4
                    ord_flag = 1 << 63 if is_pe64 else 1 << 31
                    fmt = "<Q" if is_pe64 else "<I"
                    t_i = 0
                    while thunk_off + t_i * step + step <= len(data) and t_i < 512:
                        val = struct.unpack_from(fmt, data, thunk_off + t_i * step)[0]
                        if val == 0:
                            break
                        if val & ord_flag:
                            funcs.append(f"ordinal#{val & 0xFFFF}")
                        else:
                            hint_off = _rva_to_offset(val, sections)
                            if hint_off is not None and hint_off + 2 < len(data):
                                fn = _read_cstr(data, hint_off + 2)
                                if fn:
                                    funcs.append(fn)
                        t_i += 1
                imports[dll_name] = funcs
                idx += 1

    # Parse Export Directory (index 0)
    exports: list[str] = []
    if len(data_dirs) > 0 and data_dirs[0][0] != 0:
        exp_off = _rva_to_offset(data_dirs[0][0], sections)
        if exp_off is not None and exp_off + 40 <= len(data):
            num_names = min(512, struct.unpack_from("<I", data, exp_off + 24)[0])
            names_rva = struct.unpack_from("<I", data, exp_off + 32)[0]
            names_off = _rva_to_offset(names_rva, sections)
            if names_off is not None:
                for i in range(num_names):
                    if names_off + i * 4 + 4 > len(data):
                        break
                    fn_rva = struct.unpack_from("<I", data, names_off + i * 4)[0]
                    fn_off = _rva_to_offset(fn_rva, sections)
                    if fn_off is not None:
                        fn = _read_cstr(data, fn_off)
                        if fn:
                            exports.append(fn)

    # Detect CodeView RSDS PDB path leak
    pdb_paths: list[str] = []
    pos = 0
    while True:
        idx = data.find(b"RSDS", pos)
        if idx == -1 or len(pdb_paths) >= 4:
            break
        if idx + 24 < len(data):
            cand = _read_cstr(data, idx + 24, max_len=260)
            if cand.lower().endswith(".pdb") and all(32 <= ord(c) < 127 for c in cand):
                pdb_paths.append(cand)
        pos = idx + 4

    has_clr = len(data_dirs) > 14 and data_dirs[14][0] != 0
    security = {
        "aslr": bool(dll_chars & 0x0040),
        "high_entropy_va": bool(dll_chars & 0x0020),
        "dep_nx": bool(dll_chars & 0x0100),
        "cfg": bool(dll_chars & 0x4000),
        "no_seh": bool(dll_chars & 0x0400),
        "is_dll": bool(chars & 0x2000),
        "is_dotnet_clr": has_clr,
        "has_rwx_section": any(s["rwx"] for s in sections),
        "packed_suspected": any(s["entropy"] >= 7.2 and s["raw_size"] >= 4096 for s in sections),
    }

    return {
        "valid": True,
        "format": pe_format,
        "machine": PE_MACHINES.get(machine, f"0x{machine:04x}"),
        "subsystem": PE_SUBSYSTEMS.get(subsystem, f"0x{subsystem:04x}"),
        "timestamp": timestamp,
        "image_base": hex(image_base),
        "entry_point_rva": hex(entry_rva),
        "section_count": len(sections),
        "sections": sections,
        "security": security,
        "imports": imports,
        "import_dll_count": len(imports),
        "import_function_count": sum(len(v) for v in imports.values()),
        "exports": exports[:100],
        "export_count": len(exports),
        "pdb_paths": pdb_paths,
    }


def parse_elf(data: bytes) -> dict[str, Any]:
    """Parse ELF32/ELF64 headers, sections, security flags (PIE/NX/RELRO/Canary), and symbols."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return {"valid": False, "error": "Missing ELF magic"}

    ei_class = data[4]
    ei_data = data[5]
    is_64 = ei_class == 2
    endian = "<" if ei_data == 1 else ">"

    if is_64 and len(data) >= 64:
        e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            endian + "HHIQQQIHHHHHH", data, 16
        )
    elif not is_64 and len(data) >= 52:
        e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            endian + "HHIIIIIHHHHHH", data, 16
        )
    else:
        return {"valid": False, "error": "Truncated ELF header"}

    # Program headers for NX / RELRO
    nx_enabled = False
    has_gnu_relro = False
    has_interp = False
    for i in range(min(e_phnum, 64)):
        off = e_phoff + i * e_phentsize
        if is_64 and off + 56 <= len(data):
            p_type, p_flags = struct.unpack_from(endian + "II", data, off)
        elif not is_64 and off + 32 <= len(data):
            p_type = struct.unpack_from(endian + "I", data, off)[0]
            p_flags = struct.unpack_from(endian + "I", data, off + 24)[0]
        else:
            break
        if p_type == 3:  # PT_INTERP
            has_interp = True
        elif p_type == 0x6474E551:  # PT_GNU_STACK
            nx_enabled = (p_flags & 0x1) == 0
        elif p_type == 0x6474E552:  # PT_GNU_RELRO
            has_gnu_relro = True

    # Section headers
    raw_sections: list[dict[str, Any]] = []
    for i in range(min(e_shnum, 256)):
        off = e_shoff + i * e_shentsize
        if is_64 and off + 64 <= len(data):
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _, _, sh_entsize = struct.unpack_from(
                endian + "IIQQQQIIQQ", data, off
            )
        elif not is_64 and off + 40 <= len(data):
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _, _, sh_entsize = struct.unpack_from(
                endian + "IIIIIIIIII", data, off
            )
        else:
            break
        raw_sections.append(
            {
                "name_idx": sh_name,
                "type": sh_type,
                "flags": sh_flags,
                "addr": sh_addr,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "entsize": sh_entsize,
            }
        )

    shstr_bytes = b""
    if 0 <= e_shstrndx < len(raw_sections):
        s = raw_sections[e_shstrndx]
        shstr_bytes = data[s["offset"] : min(len(data), s["offset"] + s["size"])]

    sections: list[dict[str, Any]] = []
    has_symtab = False
    has_debug = False
    for s in raw_sections:
        name = _read_cstr(shstr_bytes, s["name_idx"]) if shstr_bytes else ""
        if name == ".symtab" or s["type"] == 2:
            has_symtab = True
        if name.startswith(".debug"):
            has_debug = True
        sbytes = (
            data[s["offset"] : min(len(data), s["offset"] + s["size"])]
            if s["type"] != 8 and s["offset"] < len(data)
            else b""
        )
        perms = ""
        if s["flags"] & 0x2:
            perms += "A"
        if s["flags"] & 0x1:
            perms += "W"
        if s["flags"] & 0x4:
            perms += "X"
        sections.append(
            {
                "name": name,
                "address": hex(s["addr"]),
                "offset": s["offset"],
                "size": s["size"],
                "permissions": perms or "-",
                "entropy": shannon_entropy(sbytes) if sbytes else 0.0,
            }
        )

    # Dynamic needed libraries & BIND_NOW
    needed: list[str] = []
    bind_now = False
    for s in raw_sections:
        if s["type"] == 6:  # SHT_DYNAMIC
            str_idx = s["link"]
            dynstr = b""
            if 0 <= str_idx < len(raw_sections):
                ds = raw_sections[str_idx]
                dynstr = data[ds["offset"] : min(len(data), ds["offset"] + ds["size"])]
            entry_sz = 16 if is_64 else 8
            fmt = endian + ("qQ" if is_64 else "iI")
            pos = s["offset"]
            end = min(len(data), s["offset"] + s["size"])
            while pos + entry_sz <= end:
                d_tag, d_val = struct.unpack_from(fmt, data, pos)
                pos += entry_sz
                if d_tag == 0:
                    break
                if d_tag == 1 and dynstr:  # DT_NEEDED
                    lib = _read_cstr(dynstr, d_val)
                    if lib:
                        needed.append(lib)
                elif d_tag == 24:  # DT_BIND_NOW
                    bind_now = True
                elif d_tag == 30 and (d_val & 0x8):  # DT_FLAGS DF_BIND_NOW
                    bind_now = True
                elif d_tag == 0x6FFFFFFB and (d_val & 0x1):  # DT_FLAGS_1 DF_1_NOW
                    bind_now = True

    has_canary = b"__stack_chk_fail" in data or b"__stack_chk_guard" in data
    relro = "full" if (has_gnu_relro and bind_now) else ("partial" if has_gnu_relro else "none")
    pie = e_type == 3

    return {
        "valid": True,
        "format": "ELF64" if is_64 else "ELF32",
        "endianness": "little" if ei_data == 1 else "big",
        "elf_type": ELF_TYPES.get(e_type, f"0x{e_type:x}"),
        "machine": ELF_MACHINES.get(e_machine, f"0x{e_machine:x}"),
        "entry_point": hex(e_entry),
        "section_count": len(sections),
        "sections": sections[:64],
        "needed_libraries": needed,
        "security": {
            "pie": pie,
            "nx": nx_enabled,
            "relro": relro,
            "stack_canary": has_canary,
            "stripped": not has_symtab,
            "has_debug_info": has_debug,
            "statically_linked": not has_interp and len(needed) == 0,
            "packed_suspected": any(s["entropy"] >= 7.2 and s["size"] >= 4096 for s in sections),
        },
    }


def parse_macho(data: bytes) -> dict[str, Any]:
    """Parse Mach-O / Universal Fat header summary."""
    if len(data) < 28:
        return {"valid": False, "error": "Truncated Mach-O"}
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic in (0xCAFEBABE, 0xBEBAFECA):
        nfat = struct.unpack_from(">I", data, 4)[0]
        arches = []
        for i in range(min(nfat, 16)):
            off = 8 + i * 20
            if off + 20 <= len(data):
                cputype, _, offset, size, _ = struct.unpack_from(">IIIII", data, off)
                arches.append(
                    {
                        "cpu": MACHO_CPUTYPES.get(cputype, hex(cputype)),
                        "offset": offset,
                        "size": size,
                    }
                )
        return {"valid": True, "format": "Mach-O Fat", "architectures": arches}

    le_magic = struct.unpack_from("<I", data, 0)[0]
    if le_magic in (0xFEEDFACE, 0xFEEDFACF):
        is_64 = le_magic == 0xFEEDFACF
        cputype, _, filetype, ncmds, sizeofcmds, flags = struct.unpack_from("<IIIIII", data, 4)
        return {
            "valid": True,
            "format": "Mach-O 64" if is_64 else "Mach-O 32",
            "cpu": MACHO_CPUTYPES.get(cputype, hex(cputype)),
            "filetype": filetype,
            "load_commands": ncmds,
            "sizeofcmds": sizeofcmds,
            "security": {"pie": bool(flags & 0x200000)},
        }
    return {"valid": False, "error": "Unrecognized Mach-O magic"}


def parse_asar(data: bytes) -> dict[str, Any]:
    """Parse Electron ASAR archive header without external dependencies."""
    if len(data) < 16:
        return {"valid": False, "error": "Too small for ASAR"}
    header_pickle_size, header_size, header_str_pickle_size, json_len = struct.unpack_from(
        "<IIII", data, 0
    )
    if header_pickle_size != 4 or json_len == 0 or 16 + json_len > len(data):
        return {"valid": False, "error": "Invalid ASAR pickle header"}
    try:
        header = json.loads(data[16 : 16 + json_len].decode("utf-8"))
    except Exception as exc:
        return {"valid": False, "error": f"Invalid ASAR JSON header: {exc}"}

    files: list[dict[str, Any]] = []
    payload_base = 8 + header_size

    def _walk(node: dict[str, Any], prefix: str) -> None:
        children = node.get("files", {})
        if not isinstance(children, dict):
            return
        for name, entry in children.items():
            full = f"{prefix}/{name}" if prefix else name
            if "files" in entry:
                _walk(entry, full)
            else:
                files.append(
                    {
                        "path": full,
                        "size": int(entry.get("size", 0)),
                        "offset": int(entry.get("offset", 0)) if "offset" in entry else None,
                        "unpacked": bool(entry.get("unpacked", False)),
                    }
                )

    _walk(header, "")
    js_files = [f["path"] for f in files if f["path"].endswith((".js", ".mjs", ".cjs"))]
    source_maps = [f["path"] for f in files if f["path"].endswith(".map")]
    return {
        "valid": True,
        "format": "Electron ASAR",
        "payload_base_offset": payload_base,
        "file_count": len(files),
        "js_file_count": len(js_files),
        "source_maps": source_maps[:50],
        "has_source_maps": len(source_maps) > 0,
        "files": files[:200],
    }


def parse_zip_or_apk(path: Path) -> dict[str, Any]:
    """Inspect ZIP, Android APK, or Java JAR archives cleanly."""
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            is_apk = "AndroidManifest.xml" in names or any(n.endswith(".dex") for n in names)
            is_jar = "META-INF/MANIFEST.MF" in names and not is_apk
            dex_files = [n for n in names if n.endswith(".dex")]
            so_files = [n for n in names if n.endswith(".so")]
            abis = sorted({n.split("/")[1] for n in so_files if n.startswith("lib/") and len(n.split("/")) >= 3})
            certs = [n for n in names if n.startswith("META-INF/") and n.endswith((".RSA", ".DSA", ".EC", ".SF"))]
            fmt = "Android APK" if is_apk else ("Java JAR" if is_jar else "ZIP Archive")
            return {
                "valid": True,
                "format": fmt,
                "entry_count": len(names),
                "dex_files": dex_files,
                "native_libs": so_files[:100],
                "native_abis": abis,
                "signing_entries": certs,
                "has_android_manifest": "AndroidManifest.xml" in names,
                "has_resources_arsc": "resources.arsc" in names,
                "sample_entries": names[:40],
            }
    except Exception as exc:
        return {"valid": False, "error": f"ZIP parse failed: {exc}"}


def parse_pcap_header(data: bytes) -> dict[str, Any]:
    """Parse standard libpcap (.pcap) global header and packet count."""
    if len(data) < 24:
        return {"valid": False, "error": "Truncated PCAP"}
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        return {"valid": False, "error": "Not classic PCAP"}
    ver_maj, ver_min, _, _, snaplen, network = struct.unpack_from(endian + "HHiiii", data, 4)
    pos = 24
    pkt_count = 0
    total_cap = 0
    while pos + 16 <= len(data) and pkt_count < 100_000:
        _, _, incl_len, _ = struct.unpack_from(endian + "IIII", data, pos)
        pos += 16
        if pos + incl_len > len(data):
            break
        pos += incl_len
        pkt_count += 1
        total_cap += incl_len
    return {
        "valid": True,
        "format": "PCAP",
        "version": f"{ver_maj}.{ver_min}",
        "snaplen": snaplen,
        "link_type": network,
        "packet_count": pkt_count,
        "captured_bytes": total_cap,
    }


_WASM_SECTION_NAMES: dict[int, str] = {
    0: "custom",
    1: "type",
    2: "import",
    3: "function",
    4: "table",
    5: "memory",
    6: "global",
    7: "export",
    8: "start",
    9: "element",
    10: "code",
    11: "data",
    12: "data_count",
}


def _read_uleb128(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(data) and shift < 35:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
    raise ValueError("Truncated or malformed LEB128 integer")


def _read_wasm_name(data: bytes, pos: int) -> tuple[str, int]:
    n, pos = _read_uleb128(data, pos)
    if pos + n > len(data):
        raise ValueError("Truncated WASM UTF-8 name")
    return data[pos : pos + n].decode("utf-8", errors="replace"), pos + n


def parse_wasm(data: bytes) -> dict[str, Any]:
    """Parse WebAssembly binary header, sections, custom/debug sections, imports, and exports."""
    if len(data) < 8 or data[:4] != b"\x00asm":
        return {"valid": False, "error": "Missing WASM magic"}
    version = struct.unpack_from("<I", data, 4)[0]
    pos = 8
    sections: list[dict[str, Any]] = []
    custom_sections: list[str] = []
    imports: list[dict[str, str]] = []
    exports: list[dict[str, Any]] = []
    has_name_section = False
    has_debug_sections = False
    source_mapping_url = ""

    kind_map = {0: "func", 1: "table", 2: "mem", 3: "global", 4: "tag"}

    while pos < len(data):
        sec_id = data[pos]
        pos += 1
        try:
            sec_size, pos = _read_uleb128(data, pos)
        except ValueError:
            break
        sec_end = pos + sec_size
        if sec_end > len(data):
            break
        sec_name = _WASM_SECTION_NAMES.get(sec_id, f"unknown({sec_id})")
        sec_entry: dict[str, Any] = {"id": sec_id, "name": sec_name, "size": sec_size}

        if sec_id == 0:  # custom section
            try:
                cname, cpos = _read_wasm_name(data, pos)
                sec_entry["custom_name"] = cname
                custom_sections.append(cname)
                if cname == "name":
                    has_name_section = True
                if cname.startswith(".debug_"):
                    has_debug_sections = True
                if cname == "sourceMappingURL" and cpos < sec_end:
                    url, _ = _read_wasm_name(data, cpos)
                    source_mapping_url = url
            except ValueError:
                pass
        elif sec_id == 2:  # import section
            try:
                count, cpos = _read_uleb128(data, pos)
                for _ in range(min(count, 200)):
                    if cpos >= sec_end:
                        break
                    mod, cpos = _read_wasm_name(data, cpos)
                    fld, cpos = _read_wasm_name(data, cpos)
                    if cpos >= sec_end:
                        break
                    desc_kind = data[cpos]
                    cpos += 1
                    if desc_kind == 0:  # func typeidx
                        _, cpos = _read_uleb128(data, cpos)
                    elif desc_kind == 1:  # table: elemtype + limits
                        cpos += 1
                        flags, cpos = _read_uleb128(data, cpos)
                        _, cpos = _read_uleb128(data, cpos)
                        if flags & 1:
                            _, cpos = _read_uleb128(data, cpos)
                    elif desc_kind == 2:  # mem: limits
                        flags, cpos = _read_uleb128(data, cpos)
                        _, cpos = _read_uleb128(data, cpos)
                        if flags & 1:
                            _, cpos = _read_uleb128(data, cpos)
                    elif desc_kind == 3:  # global: valtype + mut
                        cpos += 2
                    elif desc_kind == 4:  # tag
                        cpos += 1
                        _, cpos = _read_uleb128(data, cpos)
                    else:
                        break
                    if len(imports) < 100:
                        imports.append({"module": mod, "name": fld, "kind": kind_map.get(desc_kind, str(desc_kind))})
            except ValueError:
                pass
        elif sec_id == 7:  # export section
            try:
                count, cpos = _read_uleb128(data, pos)
                for _ in range(min(count, 200)):
                    if cpos >= sec_end:
                        break
                    ename, cpos = _read_wasm_name(data, cpos)
                    if cpos >= sec_end:
                        break
                    desc_kind = data[cpos]
                    cpos += 1
                    idx, cpos = _read_uleb128(data, cpos)
                    if len(exports) < 100:
                        exports.append({"name": ename, "kind": kind_map.get(desc_kind, str(desc_kind)), "index": idx})
            except ValueError:
                pass

        sections.append(sec_entry)
        pos = sec_end

    return {
        "valid": True,
        "format": "WebAssembly",
        "version": version,
        "section_count": len(sections),
        "sections": sections[:64],
        "custom_sections": custom_sections[:50],
        "has_name_section": has_name_section,
        "has_debug_sections": has_debug_sections,
        "source_mapping_url": source_mapping_url,
        "import_count": len(imports),
        "imports": imports,
        "export_count": len(exports),
        "exports": exports,
    }


def parse_pcapng_header(data: bytes) -> dict[str, Any]:
    """Parse PCAPNG section header, interface link types, and packet counts."""
    if len(data) < 28 or data[:4] != b"\x0a\x0d\x0d\x0a":
        return {"valid": False, "error": "Not PCAPNG"}
    bom_le = struct.unpack_from("<I", data, 8)[0]
    if bom_le == 0x1A2B3C4D:
        endian = "<"
    elif struct.unpack_from(">I", data, 8)[0] == 0x1A2B3C4D:
        endian = ">"
    else:
        return {"valid": False, "error": "Invalid PCAPNG byte-order magic"}

    pos = 0
    link_types: list[int] = []
    pkt_count = 0
    total_cap = 0
    sections_count = 0
    version_str = ""

    while pos + 12 <= len(data) and pkt_count < 200_000:
        btype, btotal = struct.unpack_from(endian + "II", data, pos)
        if btotal < 12 or pos + btotal > len(data):
            break
        if btype == 0x0A0D0D0A and btotal >= 28:
            # Section Header Block may switch endianness
            if struct.unpack_from("<I", data, pos + 8)[0] == 0x1A2B3C4D:
                endian = "<"
            elif struct.unpack_from(">I", data, pos + 8)[0] == 0x1A2B3C4D:
                endian = ">"
            btotal = struct.unpack_from(endian + "I", data, pos + 4)[0]
            if btotal < 28 or pos + btotal > len(data):
                break
            vmaj, vmin = struct.unpack_from(endian + "HH", data, pos + 12)
            if not version_str:
                version_str = f"{vmaj}.{vmin}"
            sections_count += 1
        elif btype == 0x00000001 and btotal >= 20:  # IDB
            ltype = struct.unpack_from(endian + "H", data, pos + 8)[0]
            link_types.append(ltype)
        elif btype == 0x00000006 and btotal >= 32:  # EPB
            cap_len = struct.unpack_from(endian + "I", data, pos + 20)[0]
            pkt_count += 1
            total_cap += cap_len
        elif btype == 0x00000003 and btotal >= 16:  # SPB
            orig_len = struct.unpack_from(endian + "I", data, pos + 8)[0]
            pkt_count += 1
            total_cap += min(orig_len, btotal - 16)
        pos += btotal

    return {
        "valid": True,
        "format": "PCAPNG",
        "version": version_str or "1.0",
        "section_count": sections_count,
        "link_types": link_types,
        "packet_count": pkt_count,
        "captured_bytes": total_cap,
    }


def detect_artifact_kind(path: Path, data: bytes) -> str:
    """Identify artifact kind using magic bytes first, then extension heuristics."""
    ext = path.suffix.lower()
    if len(data) >= 4 and data[:2] == b"MZ":
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0] if len(data) >= 0x40 else 0
        if e_lfanew + 4 <= len(data) and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
            return "pe"
    if len(data) >= 4 and data[:4] == b"\x7fELF":
        return "elf"
    if len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] in (0xFEEDFACE, 0xFEEDFACF, 0xBEBAFECA, 0xCAFEBABE):
        return "macho"
    if len(data) >= 4 and data[:4] == b"PK\x03\x04":
        if ext == ".apk":
            return "apk"
        if ext == ".jar":
            return "jar"
        return "zip"
    if ext == ".asar" or (len(data) >= 16 and struct.unpack_from("<I", data, 0)[0] == 4 and data[16:17] == b"{"):
        return "asar"
    if len(data) >= 28 and data[:4] == b"\x0a\x0d\x0d\x0a":
        return "pcapng"
    if len(data) >= 24 and data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        return "pcap"
    if len(data) >= 4 and data[:4] == b"\x00asm":
        return "wasm"
    if len(data) >= 8 and data[:8] == b"UF2\nWQ]\x9e":
        return "firmware_uf2"
    if ext == ".hex" and data.lstrip().startswith(b":"):
        return "firmware_hex"
    if ext in (".srec", ".s19", ".s28", ".s37", ".mot") or data.lstrip()[:2] in (b"S0", b"S1", b"S2", b"S3"):
        return "firmware_srec"
    if ext in (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"):
        return "javascript"
    if ext in (".bin", ".fw", ".rom", ".img"):
        return "firmware_bin"
    return "raw_binary"


def triage_artifact(path: str | Path) -> dict[str, Any]:
    """Run complete deterministic static triage on any binary, app, archive, or firmware file."""
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Artifact not found: {p}")

    data = p.read_bytes()
    kind = detect_artifact_kind(p, data)
    hashes = compute_hashes(data)
    overall_entropy = shannon_entropy(data)

    details: dict[str, Any] = {}
    recommended_next: list[str] = []

    if kind == "pe":
        details = parse_pe(data)
        recommended_next = [
            "agent-re strings <target> --crypto",
            "agent-re disasm <target>",
            "agent-re exposure <target>",
            "agent-re rea run analyze-native-binary <target>",
        ]
    elif kind == "elf":
        details = parse_elf(data)
        recommended_next = [
            "agent-re strings <target> --crypto",
            "agent-re disasm <target>",
            "agent-re exposure <target>",
            "agent-re rea run analyze-native-binary <target>",
        ]
    elif kind == "macho":
        details = parse_macho(data)
        recommended_next = [
            "agent-re strings <target> --crypto",
            "agent-re rea run analyze-native-binary <target>",
        ]
    elif kind in ("apk", "jar", "zip"):
        details = parse_zip_or_apk(p)
        if details.get("format") == "Android APK":
            kind = "apk"
            recommended_next = [
                "agent-re exposure <target>",
                "agent-re rea run analyze-android-application <target>",
            ]
        else:
            recommended_next = ["agent-re strings <target>"]
    elif kind == "asar":
        details = parse_asar(data)
        recommended_next = [
            "agent-re web <target> --extract-dir <out>",
            "agent-re exposure <target>",
            "agent-re rea run analyze-javascript-application <target>",
        ]
    elif kind == "pcap":
        details = parse_pcap_header(data)
        recommended_next = ["agent-re protocol <target>"]
    elif kind == "pcapng":
        details = parse_pcapng_header(data)
        recommended_next = ["agent-re protocol <target>"]
    elif kind == "wasm":
        details = parse_wasm(data)
        recommended_next = [
            "agent-re exposure <target>",
            "agent-re strings <target>",
            "agent-re rea run compare-wasm-interfaces <target>",
        ]
    elif kind == "javascript":
        text = data.decode("utf-8", errors="replace")
        details = {
            "valid": True,
            "format": "JavaScript",
            "lines": text.count("\n") + 1,
            "minified_suspected": (len(text) > 500 and (len(text) / max(1, text.count("\n") + 1)) > 200),
            "has_source_mapping_url": "sourceMappingURL=" in text,
        }
        recommended_next = [
            "agent-re web <target>",
            "agent-re exposure <target>",
            "agent-re rea run analyze-javascript-application <target>",
        ]
    else:
        details = {
            "valid": True,
            "format": kind,
            "magic_hex": data[:16].hex(),
        }
        recommended_next = [
            "agent-re firmware <target>",
            "agent-re strings <target> --crypto",
        ]

    from agent_re_flow.capabilities import detect_capabilities, detect_toolchains_and_packers

    toolchains = detect_toolchains_and_packers(data, kind, details)
    capabilities = detect_capabilities(data, kind, details)

    return {
        "target": str(p),
        "file_name": p.name,
        "size_bytes": len(data),
        "hashes": hashes,
        "kind": kind,
        "overall_entropy": overall_entropy,
        "backend_used": "builtin_deterministic",
        "details": details,
        "toolchains": toolchains,
        "capabilities": capabilities,
        "recommended_next": recommended_next,
    }
