"""Tests for zero-dependency PE32/PE32+ xref scanner, Win32 .rsrc parser, and container fingerprinter."""

from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
from pathlib import Path

from agent_re_flow.mcp_server import handle_rpc_request
from agent_re_flow.pe_desktop import (
    extract_pe_resources,
    find_pe_string_xrefs,
    inspect_container_blob,
)


def _build_synthetic_rsrc(menu_items: list[tuple[int, str]], strings: dict[int, str]) -> bytes:
    """Build a minimal valid 3-level Win32 .rsrc section blob (RT_MENU + RT_STRING)."""
    # RT_MENU payload (standard MENU version=0, hdr_size=0)
    menu_blob = bytearray(struct.pack("<HH", 0, 0))
    for i, (cmd_id, label) in enumerate(menu_items):
        flags = 0x0080 if i == len(menu_items) - 1 else 0x0000
        menu_blob += struct.pack("<HH", flags, cmd_id)
        menu_blob += (label + "\x00").encode("utf-16le")

    # RT_STRING block 1 (IDs 0..15)
    str_blob = bytearray()
    for i in range(16):
        txt = strings.get(i, "")
        enc = txt.encode("utf-16le")
        str_blob += struct.pack("<H", len(txt)) + enc

    rsrc_rva = 0x3000
    # Layout:
    # 0x000: root dir (16 + 2*8 = 32 bytes) -> 0x020
    # 0x020: type dir for RT_MENU (16 + 8 = 24 bytes) -> 0x038
    # 0x038: type dir for RT_STRING (16 + 8 = 24 bytes) -> 0x050
    # 0x050: lang dir for RT_MENU (16 + 8 = 24 bytes) -> 0x068
    # 0x068: lang dir for RT_STRING (16 + 8 = 24 bytes) -> 0x080
    # 0x080: data entry MENU (16 bytes) -> 0x090
    # 0x090: data entry STRING (16 bytes) -> 0x0A0
    # 0x0A0: menu_blob (aligned to 4)
    # after: str_blob
    menu_off = 0x0A0
    str_off = (menu_off + len(menu_blob) + 3) & ~3

    buf = bytearray(str_off + len(str_blob))

    def _dir(entries: list[tuple[int, int]]) -> bytes:
        hdr = struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(entries))
        body = b"".join(struct.pack("<II", k, v) for k, v in entries)
        return hdr + body

    dir_bit = 0x80000000
    buf[0x000:0x020] = _dir([(4, dir_bit | 0x020), (6, dir_bit | 0x038)])
    buf[0x020:0x038] = _dir([(101, dir_bit | 0x050)])
    buf[0x038:0x050] = _dir([(1, dir_bit | 0x068)])
    buf[0x050:0x068] = _dir([(0x0804, 0x080)])
    buf[0x068:0x080] = _dir([(0x0804, 0x090)])
    buf[0x080:0x090] = struct.pack("<IIII", rsrc_rva + menu_off, len(menu_blob), 0, 0)
    buf[0x090:0x0A0] = struct.pack("<IIII", rsrc_rva + str_off, len(str_blob), 0, 0)
    buf[menu_off : menu_off + len(menu_blob)] = menu_blob
    buf[str_off : str_off + len(str_blob)] = str_blob
    return bytes(buf)


def _build_synthetic_pe32(tmp_path: Path) -> Path:
    """Create a minimal PE32 binary with .text (PUSH imm32 + CALL rel32), .rdata, and .rsrc."""
    image_base = 0x00400000
    str_va = image_base + 0x2000  # .rdata starts at RVA 0x2000
    text = bytearray(0x200)
    # PUSH str_va; CALL +0x10; RET
    text[0:5] = b"\x68" + struct.pack("<I", str_va)
    text[5:10] = b"\xE8" + struct.pack("<i", 0x10)
    text[10] = 0xC3

    rdata = bytearray(0x200)
    magic = b"DEMOENC\x00"
    rdata[0 : len(magic)] = magic
    wide = "CompileTool".encode("utf-16le") + b"\x00\x00"
    rdata[0x20 : 0x20 + len(wide)] = wide

    rsrc = _build_synthetic_rsrc([(32813, "&Compile"), (32940, "&Save")], {1: "Ready", 2: "Compile Done"})
    rsrc_padded = rsrc + b"\x00" * ((0x200 - (len(rsrc) % 0x200)) % 0x200)

    e_lfanew = 0x80
    opt_size = 0xE0  # PE32 optional header with 16 data directories
    sec_count = 3
    hdr_total = 0x400

    out = bytearray(hdr_total)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, e_lfanew)
    out[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", out, e_lfanew + 4, 0x014C, sec_count, 0, 0, 0, opt_size, 0x0102)

    opt_off = e_lfanew + 24
    struct.pack_into("<H", out, opt_off, 0x10B)  # PE32
    struct.pack_into("<I", out, opt_off + 28, image_base)
    struct.pack_into("<I", out, opt_off + 92, 16)
    # DataDirectory[2] = Resource (.rsrc at RVA 0x3000)
    struct.pack_into("<II", out, opt_off + 96 + 2 * 8, 0x3000, len(rsrc))

    sec_off = opt_off + opt_size
    sec_defs = [
        (b".text\x00\x00\x00", len(text), 0x1000, len(text), 0x400, 0x60000020),
        (b".rdata\x00\x00", len(rdata), 0x2000, len(rdata), 0x600, 0x40000040),
        (b".rsrc\x00\x00\x00", len(rsrc), 0x3000, len(rsrc_padded), 0x800, 0x40000040),
    ]
    for i, s in enumerate(sec_defs):
        struct.pack_into("<8sIIIIIIHHI", out, sec_off + i * 40, s[0], s[1], s[2], s[3], s[4], 0, 0, 0, 0, s[5])

    out += text + rdata + rsrc_padded
    p = tmp_path / "demo_pe32.exe"
    p.write_bytes(bytes(out))
    return p


def _build_synthetic_pe64_rip_lea(tmp_path: Path) -> Path:
    image_base = 0x140000000
    text_va = image_base + 0x1000
    str_va = image_base + 0x2000
    disp = str_va - (text_va + 7)
    text = bytearray(0x200)
    text[0:7] = b"\x48\x8D\x0D" + struct.pack("<i", disp)  # LEA RCX, [RIP + disp]
    text[7] = 0xC3

    rdata = bytearray(0x200)
    s = b"X64KEYTAG\x00"
    rdata[0 : len(s)] = s

    e_lfanew = 0x80
    opt_size = 0xF0  # PE32+
    out = bytearray(0x400)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, e_lfanew)
    out[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", out, e_lfanew + 4, 0x8664, 2, 0, 0, 0, opt_size, 0x0022)
    opt_off = e_lfanew + 24
    struct.pack_into("<H", out, opt_off, 0x20B)
    struct.pack_into("<Q", out, opt_off + 24, image_base)
    struct.pack_into("<I", out, opt_off + 108, 16)

    sec_off = opt_off + opt_size
    for i, sdef in enumerate(
        [
            (b".text\x00\x00\x00", len(text), 0x1000, len(text), 0x400, 0x60000020),
            (b".rdata\x00\x00", len(rdata), 0x2000, len(rdata), 0x600, 0x40000040),
        ]
    ):
        struct.pack_into(
            "<8sIIIIIIHHI", out, sec_off + i * 40, sdef[0], sdef[1], sdef[2], sdef[3], sdef[4], 0, 0, 0, 0, sdef[5]
        )
    out += text + rdata
    p = tmp_path / "demo_pe64.exe"
    p.write_bytes(bytes(out))
    return p


def test_pe32_string_xref_and_rsrc(tmp_path: Path) -> None:
    pe32 = _build_synthetic_pe32(tmp_path)
    xr = find_pe_string_xrefs(pe32, "DEMOENC")
    assert xr["ok"] is True
    assert xr["arch"] == "pe32"
    assert xr["string_hits"][0]["va"] == "0x402000"
    assert xr["xref_count"] >= 1
    assert xr["xrefs"][0]["kind"] == "push_imm32"
    assert xr["xrefs"][0]["insn_va"] == "0x401000"
    assert "0x40101a" in xr["xrefs"][0]["nearby_calls"]

    xr_w = find_pe_string_xrefs(pe32, "CompileTool", encoding="utf-16le")
    assert xr_w["ok"] is True
    assert xr_w["string_hits"][0]["va"] == "0x402020"

    rs = extract_pe_resources(pe32)
    assert rs["ok"] is True and rs["has_rsrc"] is True
    cmds = {m["command_id"]: m["label"] for m in rs["menus"] if m["kind"] == "command"}
    assert cmds[32813] == "Compile"
    assert cmds[32940] == "Save"
    strs = {s["id"]: s["text"] for s in rs["strings"]}
    assert strs[1] == "Ready"
    assert strs[2] == "Compile Done"


def test_pe64_rip_relative_lea_xref(tmp_path: Path) -> None:
    pe64 = _build_synthetic_pe64_rip_lea(tmp_path)
    xr = find_pe_string_xrefs(pe64, "X64KEYTAG")
    assert xr["ok"] is True
    assert xr["arch"] == "pe32+"
    assert xr["xref_count"] == 1
    assert xr["xrefs"][0]["kind"] == "lea_rip_rel"
    assert xr["xrefs"][0]["insn_va"] == "0x140001000"


def test_container_blob_fingerprinting(tmp_path: Path) -> None:
    enc = tmp_path / "sample.dpj"
    enc.write_bytes(b"DEMOENC\x00" + os.urandom(4096))
    info = inspect_container_blob(enc, block_size=16)
    assert info["magic_ascii"].startswith("DEMOENC.")
    assert info["entropy_bits_per_byte"] > 7.5
    assert info["alignments"]["offset_8"]["aligned"] is True
    assert any("encrypted" in h.lower() for h in info["hints"])


def test_pe_desktop_cli_and_mcp_dispatch(tmp_path: Path) -> None:
    pe32 = _build_synthetic_pe32(tmp_path)
    proc = subprocess.run(
        [sys.executable, "-m", "agent_re_flow.cli", "pe-rsrc", str(pe32)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert any(m["command_id"] == 32813 for m in data["menus"])

    resp = handle_rpc_request(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "pe_string_xrefs", "arguments": {"target": str(pe32), "needle": "DEMOENC"}},
        }
    )
    assert resp and resp["result"]["isError"] is False
    payload = json.loads(resp["result"]["content"][0]["text"])
    assert payload["xref_count"] >= 1
