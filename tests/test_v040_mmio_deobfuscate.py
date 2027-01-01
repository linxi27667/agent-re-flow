"""Comprehensive v0.4.0 offline test suite for Firmware MMIO Cross-Referencer & Deobfuscation Scanner.

Covers:
  - Synthetic ARM Cortex-M Thumb / Thumb-2 firmware with literal-pool LDR, MOVW/MOVT pairs,
    and post-load LDR/STR register-offset accesses (USART1, SPI1, CAN1, I2C1, TIM1, DMA1, FLASH, IWDG, RTC, ETH)
  - Zero-dependency CMSIS-SVD XML parsing with `derivedFrom` inheritance, register/bitfield resolution & XXE rejection
  - Multi-MCU auto-profiling (STM32F1/F4/G4/H7, TI MSPM0, ESP32, ESP32-S3)
  - Single-byte XOR, rolling multi-byte XOR (differential crib recovery), explicit XOR key
  - x86/x64 & ARM Thumb stack-string reconstruction
  - Base64, Hex-ASCII, and bomb-protected Zlib/Gzip payload extraction
  - Extended crypto & industrial CRC lookup table scanner (AES, SM4, ChaCha20, SHA-256, TEA, CRC32, CRC16 MODBUS/CCITT)
  - `.agent-re/` Evidence Ledger, 13-type `verify_claim`, zero-CDN HTML+SVG Dossier + `--ai-pack`
  - CLI (`firmware-mmio`, `deobfuscate`) and 27-tool (<12 KB) MCP server dispatch
"""

from __future__ import annotations

import base64
import gzip
import json
import struct
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

import pytest

from agent_re_flow.deobfuscate import (
    AES_RCON,
    AES_TE0_PREFIX_LE,
    CRC16_CCITT_TABLE_LE,
    CRC16_MODBUS_TABLE_LE,
    CRC32_TABLE_LE,
    SM4_SBOX_PREFIX,
    TEA_NEG_DELTA_LE,
    deobfuscate_artifact,
    extract_encoded_payloads,
    reconstruct_stack_strings,
    scan_crypto_artifacts,
    scan_rolling_xor,
    scan_single_byte_xor,
)
from agent_re_flow.firmware import analyze_firmware
from agent_re_flow.firmware_mmio import analyze_firmware_mmio, parse_cmsis_svd
from agent_re_flow.ledger import SUPPORTED_CLAIM_TYPES, EvidenceLedger, verify_claim
from agent_re_flow.mcp_server import TOOLS, handle_rpc_request, schema_size_bytes
from agent_re_flow.report import generate_investigation_report
from agent_re_flow.strings_crypto import AES_SBOX_PREFIX, CHACHA20_SIGMA, SHA256_K_LE, TEA_DELTA_LE


def _encode_thumb2_movw(rd: int, imm16: int) -> bytes:
    """Encode ARM Thumb-2 `MOVW Rd, #imm16` (T3)."""
    imm4 = (imm16 >> 12) & 0xF
    i_bit = (imm16 >> 11) & 0x1
    imm3 = (imm16 >> 8) & 0x7
    imm8 = imm16 & 0xFF
    hw1 = 0xF240 | (i_bit << 10) | imm4
    hw2 = (imm3 << 12) | (rd << 8) | imm8
    return struct.pack("<HH", hw1, hw2)


def _encode_thumb2_movt(rd: int, imm16: int) -> bytes:
    """Encode ARM Thumb-2 `MOVT Rd, #imm16` (T1)."""
    imm4 = (imm16 >> 12) & 0xF
    i_bit = (imm16 >> 11) & 0x1
    imm3 = (imm16 >> 8) & 0x7
    imm8 = imm16 & 0xFF
    hw1 = 0xF2C0 | (i_bit << 10) | imm4
    hw2 = (imm3 << 12) | (rd << 8) | imm8
    return struct.pack("<HH", hw1, hw2)


def _encode_thumb_str_imm(rt: int, rn: int, byte_off: int) -> bytes:
    """Encode 16-bit Thumb `STR Rt, [Rn, #imm5*4]`."""
    imm5 = (byte_off // 4) & 0x1F
    hw = 0x6000 | (imm5 << 6) | ((rn & 7) << 3) | (rt & 7)
    return struct.pack("<H", hw)


def _encode_thumb_ldr_imm(rt: int, rn: int, byte_off: int) -> bytes:
    """Encode 16-bit Thumb `LDR Rt, [Rn, #imm5*4]`."""
    imm5 = (byte_off // 4) & 0x1F
    hw = 0x6800 | (imm5 << 6) | ((rn & 7) << 3) | (rt & 7)
    return struct.pack("<H", hw)


def _encode_thumb_ldr_pc(rt: int, pc_off: int, literal_off: int) -> bytes:
    """Encode 16-bit Thumb `LDR Rt, [PC, #imm8*4]` targeting `literal_off` from `pc_off`."""
    pc_aligned = (pc_off + 4) & ~3
    imm8 = (literal_off - pc_aligned) // 4
    assert 0 <= imm8 <= 255
    hw = 0x4800 | ((rt & 7) << 8) | imm8
    return struct.pack("<H", hw)


def _build_synthetic_stm32f4_thumb_fw(path: Path) -> Path:
    """Build a stripped STM32F4 Thumb/Thumb-2 binary touching USART1, SPI1, CAN1, I2C1, TIM1, DMA1, FLASH, IWDG, RTC, ETH."""
    buf = bytearray(b"\x00" * 0x400)
    # 1. Cortex-M vector table at offset 0x0000 (flash base 0x08000000)
    vectors = [0] * 16
    vectors[0] = 0x20020000  # MSP
    vectors[1] = 0x08000101  # Reset_Handler (Thumb)
    vectors[2] = 0x08000121
    vectors[3] = 0x08000141
    vectors[11] = 0x08000151
    vectors[14] = 0x08000155
    vectors[15] = 0x08000161
    struct.pack_into("<16I", buf, 0, *vectors)

    # 2. Code block @ 0x100: LDR r3, [PC, ...] -> USART1 (0x40011000 at literal 0x180)
    #    then STR r0, [r3, #0x0C] (USART_CR1), LDR r1, [r3, #0x00] (USART_SR), STR r0, [r3, #0x08] (USART_BRR)
    code1 = (
        _encode_thumb_ldr_pc(3, 0x100, 0x180)
        + _encode_thumb_str_imm(0, 3, 0x0C)
        + _encode_thumb_ldr_imm(1, 3, 0x00)
        + _encode_thumb_str_imm(0, 3, 0x08)
        + struct.pack("<H", 0x4770)  # BX LR
    )
    buf[0x100 : 0x100 + len(code1)] = code1

    # 3. Code block @ 0x120: Thumb-2 MOVW/MOVT synthesizing SPI1 (0x40013000) -> STR CR1 (+0x00), STR DR (+0x0C)
    code2 = (
        _encode_thumb2_movw(2, 0x3000)
        + _encode_thumb2_movt(2, 0x4001)
        + _encode_thumb_str_imm(1, 2, 0x00)
        + _encode_thumb_str_imm(0, 2, 0x0C)
        + struct.pack("<H", 0x4770)
    )
    buf[0x120 : 0x120 + len(code2)] = code2

    # 4. Code block @ 0x140: Thumb-2 MOVW/MOVT synthesizing CAN1 (0x40006400) -> STR MCR (+0x00), STR BTR (+0x1C)
    code3 = (
        _encode_thumb2_movw(4, 0x6400)
        + _encode_thumb2_movt(4, 0x4000)
        + _encode_thumb_str_imm(0, 4, 0x00)
        + _encode_thumb_str_imm(1, 4, 0x1C)
        + struct.pack("<H", 0x4770)
    )
    buf[0x140 : 0x140 + len(code3)] = code3

    # 5. Literal pool @ 0x180: USART1, RCC, GPIOA, I2C1, TIM1, DMA1, FLASH, IWDG, RTC, ETH
    literals = [
        0x40011000,  # USART1 (referenced by LDR at 0x100)
        0x40023800,  # RCC
        0x40020000,  # GPIOA
        0x40005400,  # I2C1
        0x40010000,  # TIM1
        0x40026000,  # DMA1
        0x40023C00,  # FLASH
        0x40003000,  # IWDG
        0x40002800,  # RTC
        0x40028000,  # ETH
        0xE000E010,  # SysTick
    ]
    struct.pack_into(f"<{len(literals)}I", buf, 0x180, *literals)

    # 6. Also include an obfuscated XOR string + AES S-Box + Modbus CRC16 table inside the firmware
    xored_url = bytes(b ^ 0x5A for b in b"https://ota.example.invalid/stm32/v4.bin")
    buf[0x220 : 0x220 + len(xored_url)] = xored_url
    buf[0x280 : 0x280 + len(AES_SBOX_PREFIX)] = AES_SBOX_PREFIX
    buf[0x2C0 : 0x2C0 + len(CRC16_MODBUS_TABLE_LE)] = CRC16_MODBUS_TABLE_LE

    path.write_bytes(bytes(buf))
    return path


def _build_synthetic_svd(path: Path) -> Path:
    """Build a synthetic CMSIS-SVD XML with register fields and `derivedFrom` peripheral inheritance."""
    svd_xml = """<?xml version="1.0" encoding="utf-8"?>
<device schemaVersion="1.3">
  <name>STM32F4_CUSTOM_TEST</name>
  <cpu><name>CM4</name></cpu>
  <peripherals>
    <peripheral>
      <name>USART1</name>
      <groupName>USART</groupName>
      <baseAddress>0x40011000</baseAddress>
      <addressBlock><offset>0x0</offset><size>0x400</size></addressBlock>
      <registers>
        <register>
          <name>SR</name>
          <addressOffset>0x00</addressOffset>
          <size>32</size>
          <fields>
            <field><name>TXE</name><bitOffset>7</bitOffset><bitWidth>1</bitWidth><description>TX empty</description></field>
            <field><name>RXNE</name><bitRange>[5:5]</bitRange><description>RX not empty</description></field>
          </fields>
        </register>
        <register>
          <name>BRR</name>
          <addressOffset>0x08</addressOffset>
          <size>32</size>
          <fields>
            <field><name>DIV_Mantissa</name><bitRange>[15:4]</bitRange><description>Baud mantissa</description></field>
          </fields>
        </register>
        <register>
          <name>CR1</name>
          <addressOffset>0x0C</addressOffset>
          <size>32</size>
          <fields>
            <field><name>UE</name><bitOffset>13</bitOffset><bitWidth>1</bitWidth><description>USART enable</description></field>
            <field><name>TE</name><bitOffset>3</bitOffset><bitWidth>1</bitWidth><description>Transmitter enable</description></field>
          </fields>
        </register>
      </registers>
    </peripheral>
    <peripheral derivedFrom="USART1">
      <name>USART2</name>
      <baseAddress>0x40004400</baseAddress>
    </peripheral>
    <peripheral>
      <name>SPI1</name>
      <groupName>SPI</groupName>
      <baseAddress>0x40013000</baseAddress>
      <addressBlock><offset>0x0</offset><size>0x400</size></addressBlock>
      <registers>
        <register>
          <name>CR1</name>
          <addressOffset>0x00</addressOffset>
          <fields>
            <field><name>SPE</name><bitOffset>6</bitOffset><bitWidth>1</bitWidth><description>SPI enable</description></field>
            <field><name>MSTR</name><bitOffset>2</bitOffset><bitWidth>1</bitWidth><description>Master selection</description></field>
          </fields>
        </register>
        <register>
          <name>DR</name>
          <addressOffset>0x0C</addressOffset>
        </register>
      </registers>
    </peripheral>
    <peripheral>
      <name>CAN1</name>
      <groupName>CAN</groupName>
      <baseAddress>0x40006400</baseAddress>
      <addressBlock><offset>0x0</offset><size>0x400</size></addressBlock>
      <registers>
        <register><name>MCR</name><addressOffset>0x00</addressOffset></register>
        <register><name>BTR</name><addressOffset>0x1C</addressOffset></register>
      </registers>
    </peripheral>
  </peripherals>
</device>
"""
    path.write_text(svd_xml, encoding="utf-8")
    return path


def _build_obfuscated_blob(path: Path) -> Path:
    """Build a synthetic binary containing single/rolling XOR, x86/Thumb stack strings, Base64/Hex/Zlib/Gzip, and crypto tables."""
    buf = bytearray()

    # 1. Single-byte XOR (key 0x3C)
    s1 = bytes(b ^ 0x3C for b in b"https://cfg.example.invalid/device?api_key=demo9988")
    buf += b"\x00" * 16 + s1 + b"\x00" * 16

    # 2. Rolling 4-byte XOR (key "K3Y!")
    key4 = b"K3Y!"
    pt4 = b"https://telemetry.example.invalid/upload/v4"
    buf += bytes(pt4[i] ^ key4[i % len(key4)] for i in range(len(pt4))) + b"\x00" * 16

    # 3. Rolling 5-byte XOR with custom crib "MOTOR_CALIB_V4"
    key5 = b"\x13\x37\xab\xcd\xef"
    pt5 = b"MOTOR_CALIB_V4=rpm_max:3600;torque:95"
    buf += bytes(pt5[i] ^ key5[i % len(key5)] for i in range(len(pt5))) + b"\x00" * 16

    # 4. x86 stack string: MOV dword [ebp-0x10], "MODB"; MOV dword [ebp-0x0c], "US_K"; MOV byte [ebp-0x08], '!'
    buf += b"\xc7\x45\xf0MODB" + b"\xc7\x45\xf4US_K" + b"\xc6\x45\xf8!" + b"\xc6\x45\xf9\x00"
    buf += b"\x90" * 8
    # x64 MOVABS rax, "AUTH_KEY"
    buf += b"\x48\xb8AUTH_KEY" + b"\x90" * 8

    # 5. ARM Thumb stack string: MOVS r0, #ch; STRB r0, [r1, #slot] for "BOOT_OK!"
    if len(buf) % 2:
        buf += b"\x00"
    for slot, ch in enumerate(b"BOOT_OK!\x00"):
        movs = 0x2000 | ch  # MOVS r0, #ch
        strb = 0x7000 | (slot << 6) | (1 << 3) | 0  # STRB r0, [r1, #slot]
        buf += struct.pack("<HH", movs, strb)
    buf += b"\x00" * 16

    # 6. Base64-encoded JSON config
    b64_payload = base64.b64encode(b'{"endpoint":"https://b64.example.invalid/api","mode":"sync"}')
    buf += b"CFG=" + b64_payload + b"\x00" * 8

    # 7. Hex-encoded ASCII string
    hex_payload = b"SERIAL_SYNC_HEADER_V4".hex().encode("ascii")
    buf += b"HEX=" + hex_payload + b"\x00" * 8

    # 8. Embedded Zlib & Gzip payloads
    buf += zlib.compress(b"ZLIB_INNER_SECRET=token_xyz_123456") + b"\x00" * 8
    buf += gzip.compress(b"GZIP_INNER_URL=https://gz.example.invalid/fw") + b"\x00" * 8

    # 9. Extended crypto & industrial checksum constants
    for const in (
        AES_SBOX_PREFIX,
        AES_RCON,
        AES_TE0_PREFIX_LE,
        SM4_SBOX_PREFIX,
        CHACHA20_SIGMA,
        SHA256_K_LE,
        TEA_DELTA_LE,
        TEA_NEG_DELTA_LE,
        CRC32_TABLE_LE,
        CRC16_MODBUS_TABLE_LE,
        CRC16_CCITT_TABLE_LE,
    ):
        buf += const + b"\x00" * 8

    path.write_bytes(bytes(buf))
    return path


def test_firmware_mmio_thumb2_literal_svd_and_mcu_hints(tmp_path: Path) -> None:
    """Verify Thumb literal-pool LDR, Thumb-2 MOVW/MOVT, post-load register resolution, SVD inheritance, and mcu-hints export."""
    fw_path = _build_synthetic_stm32f4_thumb_fw(tmp_path / "motor_ctrl_f4.bin")
    hints_path = tmp_path / "re_hardware_hints.json"

    res = analyze_firmware_mmio(fw_path, mcu="auto", export_mcu_hints_path=hints_path)
    assert res["mcu_profile"] == "stm32f4"
    assert res["load_base"] == "0x8000000"
    assert res["scan_stats"]["thumb2_movw_movt_hits"] >= 2
    assert res["scan_stats"]["literal_pool_hits"] >= 10

    by_name = {p["name"]: p for p in res["peripherals"]}
    for expected in ("USART1", "SPI1", "CAN1", "I2C1", "TIM1", "DMA1", "FLASH", "IWDG", "RTC", "ETH", "RCC", "GPIOA"):
        assert expected in by_name, f"Missing expected peripheral {expected}; found {sorted(by_name)}"

    # Verify Thumb LDR -> post-load register recovery on USART1
    usart1 = by_name["USART1"]
    assert "thumb_ldr_literal" in usart1["sources"]
    assert "0x8000100" in usart1["code_xrefs"]
    usart_regs = {r["name"]: r for r in usart1["registers"]}
    assert {"SR", "BRR", "CR1"}.issubset(usart_regs.keys())
    assert any(f["name"] == "UE" for f in usart_regs["CR1"]["fields"])

    # Verify Thumb-2 MOVW/MOVT -> post-load register recovery on SPI1 & CAN1
    spi1 = by_name["SPI1"]
    assert "thumb2_movw_movt" in spi1["sources"]
    assert {"CR1", "DR"}.issubset({r["name"] for r in spi1["registers"]})

    can1 = by_name["CAN1"]
    assert "thumb2_movw_movt" in can1["sources"]
    assert {"MCR", "BTR"}.issubset({r["name"] for r in can1["registers"]})

    assert len(res["driver_clusters"]) >= 1

    # Verify agent-mcu-flow compatible re_hardware_hints.json export
    assert hints_path.is_file()
    hints = json.loads(hints_path.read_text(encoding="utf-8"))
    assert hints["schema"] == "agent-re-flow/mcu-hints/v1"
    assert "agent-mcu-flow" in hints["compatible_with"]
    assert hints["mmio_cross_reference"]["mcu_profile"] == "stm32f4"
    assert any(p["name"] == "USART1" for p in hints["mmio_cross_reference"]["peripherals"])

    # CMSIS-SVD XML test (including derivedFrom inheritance on USART2)
    svd_path = _build_synthetic_svd(tmp_path / "stm32f4_custom.svd")
    svd_parsed = parse_cmsis_svd(svd_path)
    assert svd_parsed["device_name"] == "STM32F4_CUSTOM_TEST"
    svd_by_name = {p["name"]: p for p in svd_parsed["peripherals"]}
    assert "USART2" in svd_by_name
    assert 0x0C in svd_by_name["USART2"]["registers"]  # inherited CR1 from USART1!

    svd_res = analyze_firmware_mmio(fw_path, svd_path=svd_path)
    assert svd_res["mcu_profile"] == "svd:STM32F4_CUSTOM_TEST"
    assert svd_res["svd"]["device_name"] == "STM32F4_CUSTOM_TEST"
    svd_touched = {p["name"]: p for p in svd_res["peripherals"]}
    assert {"USART1", "SPI1", "CAN1"}.issubset(svd_touched.keys())
    assert any(r["name"] == "CR1" for r in svd_touched["USART1"]["registers"])

    # Defense-in-depth: reject SVD XML containing DOCTYPE / ENTITY
    bad_svd = tmp_path / "xxe.svd"
    bad_svd.write_text('<!DOCTYPE foo [<!ENTITY xxe "bad">]><device><name>X</name></device>', encoding="utf-8")
    with pytest.raises(ValueError):
        parse_cmsis_svd(bad_svd)

    # Also verify `analyze_firmware(..., svd_path=...)` attaches enriched mmio_cross_reference
    fw_full = analyze_firmware(fw_path, svd_path=svd_path)
    assert fw_full["mmio_cross_reference"]["mcu_profile"] == "svd:STM32F4_CUSTOM_TEST"


def test_firmware_mmio_multi_mcu_profiles(tmp_path: Path) -> None:
    """Verify built-in profiles & auto-detection for STM32F1, STM32G4, STM32H7, MSPM0, ESP32, and ESP32-S3."""
    cases: list[tuple[str, bytes, list[int], set[str]]] = [
        ("stm32f1", b"STM32F103_BOOT", [0x40013800, 0x40021000, 0x40010800], {"USART1", "RCC", "GPIOA"}),
        ("stm32g4", b"STM32G474_INV", [0x48000000, 0x40006400, 0x40013800], {"GPIOA", "FDCAN1", "USART1"}),
        ("stm32h7", b"STM32H743_HMI", [0x58020000, 0x58024400, 0x52002000], {"GPIOA", "RCC", "FLASH"}),
        ("mspm0", b"MSPM0G3507_APP", [0x400AF000, 0x40108000, 0x40540000], {"SYSCTL", "UART0", "CANFD0"}),
        ("esp32", b"ESP32_NODE", [0x3FF40000, 0x3FF6B000, 0x3FF44000], {"UART0", "TWAI_CAN", "GPIO"}),
        ("esp32s3", b"ESP32-S3_GW", [0x60000000, 0x60038000, 0x6002B000], {"UART0", "USB_SERIAL_JTAG", "TWAI_CAN"}),
    ]
    for expected_profile, tag, addrs, expected_periphs in cases:
        blob = bytearray(b"\x00" * 0x100)
        blob[0x40 : 0x40 + len(tag)] = tag
        struct.pack_into(f"<{len(addrs)}I", blob, 0x80, *addrs)
        p = tmp_path / f"{expected_profile}.bin"
        p.write_bytes(bytes(blob))

        res = analyze_firmware_mmio(p, mcu="auto")
        assert res["mcu_profile"] == expected_profile
        found_names = {per["name"] for per in res["peripherals"]}
        assert expected_periphs.issubset(found_names), f"{expected_profile}: {found_names}"


def test_deobfuscate_xor_stack_encoded_and_crypto_artifacts(tmp_path: Path) -> None:
    """Verify single-byte XOR, rolling XOR, stack strings (x86/Thumb), Base64/Hex/Zlib/Gzip, and crypto constants."""
    blob_path = _build_obfuscated_blob(tmp_path / "obf_payload.bin")
    extract_dir = tmp_path / "unmasked_out"

    res = deobfuscate_artifact(
        blob_path,
        cribs=["MOTOR_CALIB_V4"],
        xor_key_hex="3c",
        extract_dir=extract_dir,
    )
    summary = res["summary"]
    assert summary["single_byte_xor_hits"] >= 1
    assert summary["rolling_xor_hits"] >= 2
    assert summary["explicit_xor_hits"] >= 1
    assert summary["stack_string_hits"] >= 3
    assert summary["encoded_payload_hits"] >= 4
    assert summary["crypto_artifact_hits"] >= 11

    # Single-byte XOR
    assert any("cfg.example.invalid" in h["decoded"] and h["key_hex"] == "0x3c" for h in res["xor_single_byte"])

    # Rolling multi-byte XOR (both 4-byte ASCII key and 5-byte binary key with custom crib)
    assert any("telemetry.example.invalid" in h["decoded"] and h["key_ascii"] == "K3Y!" for h in res["xor_rolling"])
    assert any("rpm_max:3600" in h["decoded"] and h["key_hex"] == "1337abcdef" for h in res["xor_rolling"])

    # Stack strings: x86 stack MOV, x64 MOVABS, and ARM Thumb MOVS+STRB
    stack_vals = {s["value"] for s in res["stack_strings"]}
    assert "MODBUS_K!" in stack_vals
    assert "AUTH_KEY" in stack_vals
    assert "BOOT_OK!" in stack_vals

    # Encoded & compressed payloads + carved files
    enc_by_kind = {p["encoding"]: p for p in res["encoded_payloads"]}
    assert "base64" in enc_by_kind and "b64.example.invalid" in enc_by_kind["base64"]["preview"]
    assert "hex_ascii" in enc_by_kind and "SERIAL_SYNC_HEADER_V4" in enc_by_kind["hex_ascii"]["preview"]
    assert "zlib" in enc_by_kind and "ZLIB_INNER_SECRET" in enc_by_kind["zlib"]["preview"]
    assert "gzip" in enc_by_kind and "GZIP_INNER_URL" in enc_by_kind["gzip"]["preview"]
    assert all(Path(p["extracted_file"]).is_file() for p in res["encoded_payloads"])

    # Extended crypto & CRC constants
    algos = {c["algorithm"] for c in res["crypto_artifacts"]}
    for want in (
        "AES_SBOX",
        "AES_RCON",
        "AES_TE0_LE",
        "SM4_SBOX",
        "CHACHA20_SIGMA",
        "SHA256_K_LE",
        "TEA_XTEA_DELTA_LE",
        "TEA_XTEA_NEG_DELTA_LE",
        "CRC32_IEEE_TABLE_LE",
        "CRC16_MODBUS_TABLE_LE",
        "CRC16_CCITT_TABLE_LE",
    ):
        assert want in algos, f"Missing crypto artifact {want}"

    # Verify direct unit-level bomb-protection truncation cap on extract_encoded_payloads
    big_gz = gzip.compress(b"B" * 20_000)
    capped = extract_encoded_payloads(big_gz, max_decompressed_bytes=512)
    assert len(capped) == 1
    assert capped[0]["decoded_length"] == 512
    assert capped[0]["truncated_at_cap"] is True

    # Ensure helper APIs handle tiny/empty inputs cleanly without raising
    assert scan_single_byte_xor(b"") == []
    assert scan_rolling_xor(b"short") == []
    assert reconstruct_stack_strings(b"\x00" * 16) == []
    assert scan_crypto_artifacts(b"\x00" * 32) == []


def test_v040_ledger_claims_html_dossier_cli_and_mcp(tmp_path: Path) -> None:
    """Verify 13 claim types, ledger integration, zero-CDN HTML+SVG dossier, CLI subcommands, and 27-tool MCP."""
    fw_path = _build_synthetic_stm32f4_thumb_fw(tmp_path / "ctrl_v4.bin")
    obf_path = _build_obfuscated_blob(tmp_path / "obf_v4.bin")
    ws = tmp_path / "ws_v040"

    assert len(SUPPORTED_CLAIM_TYPES) == 13
    assert "touches_peripheral" in SUPPORTED_CLAIM_TYPES
    assert "has_obfuscated_string" in SUPPORTED_CLAIM_TYPES

    # 1. Mechanical claims: touches_peripheral, has_obfuscated_string, extended has_crypto
    v1 = verify_claim(fw_path, "touches_peripheral", "USART1:CR1", workspace=ws)
    assert v1["status"] == "VERIFIED"
    v2 = verify_claim(fw_path, "touches_peripheral", "SPI1", workspace=ws)
    assert v2["status"] == "VERIFIED"
    v3 = verify_claim(fw_path, "touches_peripheral", "CRYP", workspace=ws)
    assert v3["status"] == "REFUTED"

    v4 = verify_claim(fw_path, "has_obfuscated_string", "ota.example.invalid", workspace=ws)
    assert v4["status"] == "VERIFIED"
    v5 = verify_claim(obf_path, "has_obfuscated_string", "MODBUS_K!", workspace=ws)
    assert v5["status"] == "VERIFIED"
    v6 = verify_claim(obf_path, "has_crypto", "SM4_SBOX", workspace=ws)
    assert v6["status"] == "VERIFIED"
    v7 = verify_claim(fw_path, "has_crypto", "CRC16_MODBUS_TABLE_LE", workspace=ws)
    assert v7["status"] == "VERIFIED"

    # 2. Record MMIO & deobfuscate into `.agent-re/` ledger, then generate interactive HTML+SVG Dossier + AI pack
    mmio = analyze_firmware_mmio(fw_path)
    EvidenceLedger(ws).record(tool="firmware-mmio", target=str(fw_path), backend="builtin_mmio(stm32f4)", data=mmio)
    deob = deobfuscate_artifact(fw_path)
    EvidenceLedger(ws).record(tool="deobfuscate", target=str(fw_path), backend="builtin_deobfuscate", data=deob)

    rep_dir = tmp_path / "dossier_v4"
    rep = generate_investigation_report(fw_path, rep_dir, workspace=ws, ai_pack=True)
    assert rep["has_mmio_visualization"] is True
    assert rep["has_deobfuscation_findings"] is True

    html_txt = Path(rep["html_report"]).read_text(encoding="utf-8")
    stripped_ns = html_txt.replace('xmlns="http://www.w3.org/2000/svg"', "")
    assert "http://" not in stripped_ns and "https://" not in stripped_ns
    assert 'aria-label="MCU Peripheral MMIO Cross-Reference Map"' in html_txt
    assert "id='mmio-panel'" in html_txt
    assert "id='deobfuscation-panel'" in html_txt
    assert "USART1" in html_txt and "SPI1" in html_txt and "CAN1" in html_txt
    assert "CRC16_MODBUS_TABLE_LE" in html_txt

    ai_pack = Path(rep["ai_pack_dir"])
    assert (ai_pack / "mmio_peripherals.json").is_file()
    assert (ai_pack / "deobfuscation.json").is_file()

    # 3. CLI subprocess checks: `firmware-mmio` and `deobfuscate`
    p_mmio = subprocess.run(
        [sys.executable, "-m", "agent_re_flow.cli", "firmware-mmio", str(fw_path), "--workspace", str(ws)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_mmio.returncode == 0, p_mmio.stderr
    cli_mmio = json.loads(p_mmio.stdout)
    assert cli_mmio["mcu_profile"] == "stm32f4"
    assert cli_mmio["evidence_id"].startswith("EV-")

    p_deob = subprocess.run(
        [
            sys.executable,
            "-m",
            "agent_re_flow.cli",
            "deobfuscate",
            str(obf_path),
            "--crib",
            "MOTOR_CALIB_V4",
            "--workspace",
            str(ws),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_deob.returncode == 0, p_deob.stderr
    cli_deob = json.loads(p_deob.stdout)
    assert cli_deob["summary"]["rolling_xor_hits"] >= 2
    assert cli_deob["evidence_id"].startswith("EV-")

    # 4. MCP Server: 27 tools & strict < 12 KB schema ceiling
    assert len(TOOLS) == 27
    sz = schema_size_bytes()
    assert sz < 12_288, f"MCP schema exceeded 12 KB budget: {sz} bytes"

    def _call_mcp(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        resp = handle_rpc_request(
            {"jsonrpc": "2.0", "id": 400, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
        )
        assert resp and resp["result"]["isError"] is False, resp
        return json.loads(resp["result"]["content"][0]["text"])

    m_mmio = _call_mcp("firmware_mmio", {"target": str(fw_path), "workspace": str(ws)})
    assert m_mmio["mcu_profile"] == "stm32f4"
    assert m_mmio["scan_stats"]["peripherals_touched"] >= 10

    m_deob = _call_mcp("deobfuscate_artifact", {"target": str(obf_path), "cribs": ["MOTOR_CALIB_V4"]})
    assert m_deob["summary"]["crypto_artifact_hits"] >= 11
    assert m_deob["summary"]["stack_string_hits"] >= 3


def _build_synthetic_arm_elf32(path: Path) -> Path:
    """Build a minimal ELF32 ARM binary with an allocated .text section at 0x08000000 containing Thumb-2 MMIO loads."""
    text_code = (
        b"\x00" * 0x40
        + _encode_thumb2_movw(3, 0x1000)
        + _encode_thumb2_movt(3, 0x4001)  # USART1 0x40011000
        + _encode_thumb_str_imm(0, 3, 0x0C)  # CR1
        + struct.pack("<H", 0x4770)
        + b"\x00" * 16
        + struct.pack("<2I", 0x40023800, 0x40020000)  # RCC, GPIOA
    )
    shstr = b"\x00.text\x00.shstrtab\x00"
    buf = bytearray(0x400)
    # ELF32 LE header: e_type=ET_EXEC(2), e_machine=EM_ARM(40), e_entry=0x08000041, e_shoff=0x200, e_shnum=3, e_shstrndx=2
    buf[0:16] = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
    struct.pack_into("<HHIIIIIHHHHHH", buf, 16, 2, 40, 1, 0x08000041, 0, 0x200, 0, 52, 0, 0, 40, 3, 2)
    # .text at file offset 0x100, vaddr 0x08000000
    buf[0x100 : 0x100 + len(text_code)] = text_code
    buf[0x300 : 0x300 + len(shstr)] = shstr
    # Section 1: .text (SHF_ALLOC|SHF_EXECINSTR = 0x6)
    struct.pack_into("<IIIIIIIIII", buf, 0x200 + 40, 1, 1, 0x6, 0x08000000, 0x100, len(text_code), 0, 0, 4, 0)
    # Section 2: .shstrtab
    struct.pack_into("<IIIIIIIIII", buf, 0x200 + 80, 7, 3, 0x0, 0, 0x300, len(shstr), 0, 0, 1, 0)
    path.write_bytes(bytes(buf))
    return path


def test_v040_elf32_mmio_cli_flags_and_guardrails(tmp_path: Path) -> None:
    """Verify ELF32 ARM MMIO segment decoding, padding-clean XOR output, CLI --svd/--export-mcu-hints, and guardrails."""
    elf_path = _build_synthetic_arm_elf32(tmp_path / "stripped_cm4.elf")
    svd_path = _build_synthetic_svd(tmp_path / "custom.svd")
    hints_out = tmp_path / "elf_hints.json"

    res = analyze_firmware_mmio(elf_path, mcu="stm32f4")
    assert res["container_format"] == "elf32"
    assert res["load_base"] == "0x8000000"
    by_name = {p["name"]: p for p in res["peripherals"]}
    assert {"USART1", "RCC", "GPIOA"}.issubset(by_name.keys())
    assert any(r["name"] == "CR1" for r in by_name["USART1"]["registers"])

    # CLI with --svd and --export-mcu-hints
    p_svd = subprocess.run(
        [
            sys.executable,
            "-m",
            "agent_re_flow.cli",
            "firmware-mmio",
            str(elf_path),
            "--svd",
            str(svd_path),
            "--export-mcu-hints",
            str(hints_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_svd.returncode == 0, p_svd.stderr
    assert hints_out.is_file()
    hints = json.loads(hints_out.read_text(encoding="utf-8"))
    assert hints["mmio_cross_reference"]["svd"]["device_name"] == "STM32F4_CUSTOM_TEST"

    # Verify zero-padding boundary stops XOR leakage cleanly
    obf_path = _build_obfuscated_blob(tmp_path / "clean_xor.bin")
    deob = deobfuscate_artifact(obf_path, cribs=["MOTOR_CALIB_V4"])
    single_hit = next(h for h in deob["xor_single_byte"] if "cfg.example.invalid" in h["decoded"])
    assert not single_hit["decoded"].startswith("<<<")
    assert not single_hit["decoded"].endswith("<<<")

    roll_hit = next(h for h in deob["xor_rolling"] if "telemetry.example.invalid" in h["decoded"])
    assert roll_hit["decoded"] == "https://telemetry.example.invalid/upload/v4"
    assert roll_hit["key_ascii"] == "K3Y!"

    # Validation guardrails
    with pytest.raises(ValueError):
        analyze_firmware_mmio(elf_path, mcu="invalid_mcu_family")
    with pytest.raises(ValueError):
        deobfuscate_artifact(obf_path, xor_key_hex="not_hex!")
    with pytest.raises(FileNotFoundError):
        analyze_firmware_mmio(tmp_path / "missing.bin")

