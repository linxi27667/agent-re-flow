"""Tests for toolchain/packer fingerprinting, capa-style capabilities, WASM, PCAPNG/USBPcap, and diff engine."""

from __future__ import annotations

import struct
from pathlib import Path

from agent_re_flow.binary_parser import triage_artifact
from agent_re_flow.capabilities import detect_capabilities, detect_toolchains_and_packers
from agent_re_flow.diff_engine import diff_artifacts
from agent_re_flow.exposure_audit import audit_exposure


def _leb128(val: int) -> bytes:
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


def _wasm_name(s: str) -> bytes:
    raw = s.encode("utf-8")
    return _leb128(len(raw)) + raw


def _build_synthetic_wasm(path: Path) -> Path:
    buf = bytearray(b"\x00asm" + struct.pack("<I", 1))
    # Custom section: name
    name_sec = _wasm_name("name") + b"\x00\x00"
    buf += b"\x00" + _leb128(len(name_sec)) + name_sec
    # Custom section: sourceMappingURL
    sm_sec = _wasm_name("sourceMappingURL") + _wasm_name("app.wasm.map")
    buf += b"\x00" + _leb128(len(sm_sec)) + sm_sec
    # Custom section: .debug_info
    dbg_sec = _wasm_name(".debug_info") + b"\x01\x02"
    buf += b"\x00" + _leb128(len(dbg_sec)) + dbg_sec
    # Import section (id=2): 1 func import env.fetch_secret
    imp_body = _leb128(1) + _wasm_name("env") + _wasm_name("libusb_open") + b"\x00" + _leb128(0)
    buf += b"\x02" + _leb128(len(imp_body)) + imp_body
    # Export section (id=7): 1 func export run_calc
    exp_body = _leb128(1) + _wasm_name("run_calc") + b"\x00" + _leb128(0)
    buf += b"\x07" + _leb128(len(exp_body)) + exp_body
    path.write_bytes(bytes(buf))
    return path


def _build_pcapng_usbpcap(path: Path, payloads: list[bytes]) -> Path:
    # SHB (LE)
    shb = struct.pack("<II I HH q I", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    # IDB link_type=249 (LINKTYPE_USBPCAP)
    idb = struct.pack("<II HH I I", 0x00000001, 20, 249, 0, 65535, 20)
    out = bytearray(shb + idb)
    for idx, pl in enumerate(payloads):
        usbpcap_hdr = bytearray(27)
        struct.pack_into("<H", usbpcap_hdr, 0, 27)  # header len
        pkt = bytes(usbpcap_hdr) + pl
        pad_len = (4 - (len(pkt) % 4)) % 4
        btotal = 28 + len(pkt) + pad_len + 4
        epb = struct.pack("<II IIIII", 0x00000006, btotal, 0, 0, idx * 1000, len(pkt), len(pkt))
        out += epb + pkt + b"\x00" * pad_len + struct.pack("<I", btotal)
    path.write_bytes(bytes(out))
    return path


def test_toolchains_packers_and_capabilities_detection() -> None:
    sample = (
        b"UPX0UPX1UPX! MEI\x0c\x0b\x0a\x0b\x0e rustc/1.84.0 \xff Go buildinf: "
        b"VCRUNTIME140.dll pxCurrentTCB xTaskCreate FreeRTOS "
        b"Modbus AT+QMTOPEN SetCommState"
    )
    tc = detect_toolchains_and_packers(sample, "raw_binary", {"sections": [{"name": "UPX0", "raw_size": 8192, "entropy": 7.8}]})
    names = {t["name"] for t in tc}
    assert {"UPX", "PyInstaller", "Rust", "Go", "MSVC", "FreeRTOS", "HighEntropyPacked"}.issubset(names)

    caps = detect_capabilities(
        sample,
        "pe",
        {
            "imports": {
                "KERNEL32.dll": ["CreateFileW", "SetCommState", "IsDebuggerPresent"],
                "USER32.dll": ["PostMessageW"],
            }
        },
    )
    cap_ids = {c["id"] for c in caps}
    assert "comm/industrial-protocol" in cap_ids
    assert "comm/serial-uart" in cap_ids
    assert "gui/win32-window-control" in cap_ids
    assert "fs/file-io" in cap_ids
    assert "anti-analysis/anti-debug" in cap_ids


def test_wasm_triage_and_exposure(tmp_path: Path) -> None:
    wasm_p = _build_synthetic_wasm(tmp_path / "mod.wasm")
    tri = triage_artifact(wasm_p)
    assert tri["kind"] == "wasm"
    d = tri["details"]
    assert d["valid"] is True
    assert d["has_name_section"] is True
    assert d["has_debug_sections"] is True
    assert d["source_mapping_url"] == "app.wasm.map"
    assert d["imports"][0]["name"] == "libusb_open"
    assert d["exports"][0]["name"] == "run_calc"
    assert any(c["id"] == "comm/usb-hid" for c in tri["capabilities"])

    exp = audit_exposure(wasm_p)
    codes = {f["code"] for f in exp["findings"]}
    assert {"WASM_SOURCEMAP_REFERENCE", "WASM_DWARF_DEBUG_PRESENT", "WASM_DEBUG_NAME_SECTION"}.issubset(codes)
    assert exp["hardening_grade"] not in ("A", "B")


def test_pcapng_usbpcap_triage(tmp_path: Path) -> None:
    cap = _build_pcapng_usbpcap(tmp_path / "usb.pcapng", [b"\x5a\x01\x02", b"\x5a\x02\x03"])
    tri = triage_artifact(cap)
    assert tri["kind"] == "pcapng"
    assert tri["details"]["valid"] is True
    assert tri["details"]["packet_count"] == 2
    assert 249 in tri["details"]["link_types"]


def test_byte_and_structural_diff_engine(pe64_path: Path, tmp_path: Path) -> None:
    pe_b = tmp_path / "sample_app_v2.exe"
    buf = bytearray(pe64_path.read_bytes())
    buf[0x450] = (buf[0x450] + 5) & 0xFF
    pe_b.write_bytes(bytes(buf))

    diff = diff_artifacts(pe64_path, pe_b)
    assert diff["identical"] is False
    assert diff["similarity_ratio"] > 0.99
    assert diff["byte_diff_range_count"] == 1
    r0 = diff["byte_diff_ranges"][0]
    assert r0["offset_hex"] == "0x450"
    assert r0["u8_delta"] == 5

    # Text unified diff check
    ta = tmp_path / "cfg_a.xml"
    tb = tmp_path / "cfg_b.xml"
    ta.write_text("<widget>\n  <color>112233</color>\n</widget>\n", encoding="utf-8")
    tb.write_text("<widget>\n  <color>ff00aa</color>\n</widget>\n", encoding="utf-8")
    td = diff_artifacts(ta, tb)
    assert any("-  <color>112233</color>" in ln for ln in td["text_unified_diff_lines"])
    assert any("+  <color>ff00aa</color>" in ln for ln in td["text_unified_diff_lines"])
