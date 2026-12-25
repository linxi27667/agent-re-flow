"""Tests for PE, ELF, APK, ASAR, and strings/crypto static analyzers."""

from __future__ import annotations

import struct
from pathlib import Path

from agent_re_flow.binary_parser import triage_artifact
from agent_re_flow.firmware import analyze_firmware
from agent_re_flow.strings_crypto import extract_strings_and_iocs


def test_triage_pe64_headers_imports_pdb(pe64_path: Path) -> None:
    res = triage_artifact(pe64_path)
    assert res["kind"] == "pe"
    det = res["details"]
    assert det["valid"] is True
    assert det["format"] == "PE32+"
    assert "x86_64" in det["machine"]
    assert det["security"]["aslr"] is True
    assert det["security"]["dep_nx"] is True
    assert "KERNEL32.dll" in det["imports"]
    assert "CreateFileW" in det["imports"]["KERNEL32.dll"]
    assert any("secret_agent.pdb" in p for p in det["pdb_paths"])


def test_triage_elf64_security_flags(elf64_path: Path) -> None:
    res = triage_artifact(elf64_path)
    assert res["kind"] == "elf"
    det = res["details"]
    assert det["valid"] is True
    assert det["format"] == "ELF64"
    assert det["security"]["pie"] is True
    assert det["security"]["nx"] is True
    assert det["security"]["stack_canary"] is True
    assert det["security"]["stripped"] is False


def test_triage_apk_and_asar(apk_path: Path, asar_path: Path) -> None:
    apk_res = triage_artifact(apk_path)
    assert apk_res["kind"] == "apk"
    assert "classes.dex" in apk_res["details"]["dex_files"]
    assert "arm64-v8a" in apk_res["details"]["native_abis"]

    asar_res = triage_artifact(asar_path)
    assert asar_res["kind"] == "asar"
    assert asar_res["details"]["valid"] is True
    assert asar_res["details"]["has_source_maps"] is True
    assert asar_res["details"]["js_file_count"] == 1


def test_strings_iocs_and_crypto_detection(pe64_path: Path) -> None:
    res = extract_strings_and_iocs(pe64_path, include_crypto=True)
    assert res["total_unique_strings"] >= 4
    assert "https://api.example.invalid/v1/auth" in res["iocs"]["urls"]
    assert "wss://stream.example.invalid/telemetry" in res["iocs"]["websockets"]
    assert any(cmd.startswith("AT+QMTOPEN") for cmd in res["iocs"]["at_commands"])
    assert res["ioc_counts"]["secret_hints"] >= 1
    assert any(s["encoding"] == "utf-16le" and "DeviceTelemetrySync" in s["value"] for s in res["strings"])
    algos = {c["algorithm"] for c in res["crypto_constants"]}
    assert {"AES_SBOX", "SHA256_K_LE", "CHACHA20_SIGMA"}.issubset(algos)


def test_triage_macho_pcap_and_uf2(tmp_path: Path) -> None:
    # Synthetic Mach-O 64 ARM64 PIE header
    macho = tmp_path / "sample.macho"
    macho.write_bytes(struct.pack("<7I", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 0x20, 0x00200000) + b"\x00" * 32)
    mres = triage_artifact(macho)
    assert mres["kind"] == "macho"
    assert mres["details"]["cpu"] == "ARM64"
    assert mres["details"]["security"]["pie"] is True

    # Synthetic classic PCAP with 2 packets
    pcap = tmp_path / "cap.pcap"
    ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pkt1 = struct.pack("<IIII", 1700000000, 0, 4, 4) + b"\xfe\x01\x02\x03"
    pkt2 = struct.pack("<IIII", 1700000001, 0, 4, 4) + b"\xfe\x01\x03\x04"
    pcap.write_bytes(ghdr + pkt1 + pkt2)
    pres = triage_artifact(pcap)
    assert pres["kind"] == "pcap"
    assert pres["details"]["packet_count"] == 2

    # Synthetic UF2 block targeting 0x10000000 (RP2040 family)
    uf2 = tmp_path / "pico.uf2"
    payload = struct.pack("<16I", 0x20040000, 0x10000101, 0x10000121, 0x10000141, 0, 0, 0, 0, 0, 0, 0, 0x10000151, 0, 0, 0x10000155, 0x10000161)
    blk = bytearray(512)
    struct.pack_into("<8I", blk, 0, 0x0A324655, 0x9E5D5157, 0x00002000, 0x10000000, len(payload), 0, 1, 0xE48BFF56)
    blk[32 : 32 + len(payload)] = payload
    struct.pack_into("<I", blk, 508, 0x0AB16F30)
    uf2.write_bytes(bytes(blk))
    fres = analyze_firmware(uf2)
    assert fres["container_format"] == "uf2"
    assert fres["uf2"]["family_ids"] == ["0xe48bff56"]
    assert fres["cortex_m_vector_table"]["detected"] is True

