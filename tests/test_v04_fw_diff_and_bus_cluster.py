"""Unit tests for dual-version firmware structural diff (`fw-diff`) and industrial bus clustering (`bus-cluster`)."""

from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

from agent_re_flow.bus_cluster import cluster_bus_frames
from agent_re_flow.deobfuscate import CRC16_MODBUS_TABLE_LE
from agent_re_flow.fw_diff import diff_firmware_images
from agent_re_flow.mcp_server import TOOLS, handle_rpc_request, schema_size_bytes
from agent_re_flow.protocol import crc16_ccitt_false, crc16_modbus
from agent_re_flow.strings_crypto import AES_SBOX_PREFIX


def _high_entropy_bytes(seed: bytes, length: int) -> bytes:
    """Deterministic pseudo-random high-entropy payload (~7.8 bits/byte) for encrypted/compressed zone testing."""
    out = bytearray()
    ctr = 0
    while len(out) < length:
        out.extend(hashlib.sha256(seed + struct.pack("<I", ctr)).digest())
        ctr += 1
    return bytes(out[:length])


def _build_cortex_m_fw_pair(tmp_path: Path) -> tuple[Path, Path]:
    """Create two synthetic Cortex-M bare-metal/RTOS firmware images with vector, string, crypto, and entropy diffs."""
    # Baseline firmware v1 (4096 bytes)
    fw1 = bytearray(b"\x00" * 4096)
    vecs1 = [0] * 20
    vecs1[0] = 0x20020000  # Initial MSP
    vecs1[1] = 0x08000201  # Reset_Handler
    vecs1[2] = 0x08000221  # NMI
    vecs1[3] = 0x08000241  # HardFault
    vecs1[11] = 0x08000261  # SVC
    vecs1[14] = 0x08000281  # PendSV
    vecs1[15] = 0x080002A1  # SysTick
    vecs1[16] = 0x08000301  # IRQ0
    vecs1[17] = 0x08000321  # IRQ1
    struct.pack_into("<20I", fw1, 0, *vecs1)

    s1 = (
        b"FreeRTOS pxCurrentTCB xTaskCreate\x00"
        b"FW_VERSION=v1.2.0\x00"
        b"AT+MQTTPUB=topic/old\x00"
        b"MODBUS_SLAVE_ADDR=1\x00"
        b"https://ota.example.invalid/v1/image.bin\x00"
    )
    fw1[0x200 : 0x200 + len(s1)] = s1
    # Region 0x800..0xC00: erased flash padding in v1
    fw1[0x800:0xC00] = b"\xff" * 0x400
    # Region 0xC00..0xE00: plaintext config in v1
    fw1[0xC00:0xE00] = b"CALIB_TABLE_PLAINTEXT_V1=0001020304050607\n" * 12

    # Updated firmware v2 (4352 bytes): shifted vector handlers, new IRQ1, new AES table, encrypted payload
    fw2 = bytearray(fw1)
    fw2.extend(b"\xff" * 256)
    vecs2 = list(vecs1)
    vecs2[1] = 0x08000241  # Reset_Handler shifted +0x40
    vecs2[15] = 0x080002C1  # SysTick shifted +0x20
    vecs2[17] = 0x08000381  # IRQ1 changed
    struct.pack_into("<20I", fw2, 0, *vecs2)

    s2 = (
        b"FreeRTOS pxCurrentTCB xTaskCreate lwip_ tcp_pcb\x00"
        b"FW_VERSION=v2.0.1\x00"
        b"AT+MQTTPUB=topic/v2\x00"
        b"CANOPEN_NODE_ID=7\x00"
        b"https://ota.example.invalid/v2/signed.bin\x00"
    )
    fw2[0x200 : 0x200 + len(s2)] = s2
    fw2[0x400 : 0x400 + len(AES_SBOX_PREFIX)] = AES_SBOX_PREFIX
    fw2[0x440 : 0x440 + len(CRC16_MODBUS_TABLE_LE)] = CRC16_MODBUS_TABLE_LE
    # Region 0xC00..0xE00 replaced with high-entropy encrypted blob!
    fw2[0xC00:0xE00] = _high_entropy_bytes(b"v2-encrypted-section", 0x200)

    p1 = tmp_path / "ctrl_v1.bin"
    p2 = tmp_path / "ctrl_v2.bin"
    p1.write_bytes(bytes(fw1))
    p2.write_bytes(bytes(fw2))
    return p1, p2


def _build_elf32_pair(tmp_path: Path) -> tuple[Path, Path]:
    def _make_elf(p: Path, text_blob: bytes, ro_blob: bytes) -> Path:
        shstr = b"\x00.text\x00.rodata\x00.shstrtab\x00"
        buf = bytearray(0x800)
        buf[0:16] = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
        struct.pack_into("<HHIIIIIHHHHHH", buf, 16, 2, 40, 1, 0x08000001, 0, 0x500, 0, 52, 0, 0, 40, 4, 3)
        buf[0x100 : 0x100 + len(text_blob)] = text_blob
        buf[0x300 : 0x300 + len(ro_blob)] = ro_blob
        buf[0x480 : 0x480 + len(shstr)] = shstr
        struct.pack_into("<IIIIIIIIII", buf, 0x500 + 40, 1, 1, 0x6, 0x08000000, 0x100, len(text_blob), 0, 0, 4, 0)
        struct.pack_into("<IIIIIIIIII", buf, 0x500 + 80, 7, 1, 0x2, 0x08000200, 0x300, len(ro_blob), 0, 0, 4, 0)
        struct.pack_into("<IIIIIIIIII", buf, 0x500 + 120, 15, 3, 0x0, 0, 0x480, len(shstr), 0, 0, 1, 0)
        p.write_bytes(bytes(buf))
        return p

    e1 = _make_elf(tmp_path / "app_v1.elf", b"\x00\xbf" * 64, b"UART1_BAUD=115200\x00" * 4)
    e2 = _make_elf(tmp_path / "app_v2.elf", b"\x00\xbf" * 48 + b"\x70\x47" * 32, b"UART1_BAUD=921600\x00" * 6)
    return e1, e2


def test_fw_diff_heatmap_entropy_strings_vectors_elf_and_zero_cdn_html(tmp_path: Path) -> None:
    fw1, fw2 = _build_cortex_m_fw_pair(tmp_path)
    out_html = tmp_path / "fw_diff_dossier.html"

    rep = diff_firmware_images(fw1, fw2, block_size=256, out_html=out_html)
    assert rep["summary"]["identical"] is False
    assert rep["summary"]["size_delta_bytes"] == 256
    assert rep["summary"]["changed_blocks"] >= 4
    assert rep["summary"]["hotspot_count"] >= 2
    assert rep["summary"]["entropy_delta_zone_count"] >= 1
    assert rep["summary"]["vector_slots_changed"] == 3

    # Vector table slot diffs
    vt_names = {s["name"] for s in rep["vector_table_diff"]["changed_slots"]}
    assert {"Reset_Handler", "SysTick_Handler", "IRQ1_Handler"} <= vt_names

    # Encrypted / compressed entropy shift zone detected at 0xC00
    transitions = {z["transition"] for z in rep["entropy_delta_zones"]}
    assert "plaintext_to_encrypted_or_compressed" in transitions

    # Strings, protocol constants, crypto tables, RTOS/middleware deltas
    assert any("v2.0.1" in s for s in rep["strings_added"])
    assert any("v1.2.0" in s for s in rep["strings_removed"])
    assert "CANOPEN_NODE_ID" in rep["protocol_constants_added"].get("protocol_tokens", [])
    assert "AES_SBOX" in rep["crypto_added"]
    assert "CRC16_MODBUS_TABLE_LE" in rep["crypto_added"]
    assert "LwIP" in rep["rtos_middleware_added"]

    # Zero-CDN offline HTML+SVG check
    assert out_html.is_file()
    html_txt = out_html.read_text(encoding="utf-8")
    assert "BLOCK-LEVEL CHANGE HEATMAP" in html_txt
    assert "DUAL-VERSION SHANNON ENTROPY PROFILE" in html_txt
    assert "Reset_Handler" in html_txt
    stripped_ns = html_txt.replace('xmlns="http://www.w3.org/2000/svg"', "")
    assert "http://" not in stripped_ns and "https://" not in stripped_ns

    # ELF32 section-aware diff
    e1, e2 = _build_elf32_pair(tmp_path)
    erep = diff_firmware_images(e1, e2, block_size=128)
    assert erep["firmware_a"]["format"] == "elf32"
    assert erep["firmware_b"]["format"] == "elf32"
    sec_names = {s["name"] for s in erep["elf_sections_changed"]}
    assert {".text", ".rodata"} <= sec_names


def test_bus_cluster_mixed_serial_modbus_custom_and_can_logs(tmp_path: Path) -> None:
    # 1. Mixed serial capture: Modbus RTU FC03 requests + Modbus RTU FC06 writes + custom AA 55 telemetry + 1 outlier
    lines: list[str] = []
    # 5x Modbus RTU FC03 (Read Holding Registers, 8B)
    for reg_hi in range(5):
        body = bytes([0x01, 0x03, 0x00, reg_hi * 2, 0x00, 0x04])
        frame = body + struct.pack("<H", crc16_modbus(body))
        lines.append(f"TX | {frame.hex(' ')}")
    # 4x Modbus RTU FC06 (Write Single Register, 8B)
    for idx in range(4):
        body = bytes([0x01, 0x06, 0x00, 0x10, 0x01, 0x20 + idx * 5])
        frame = body + struct.pack("<H", crc16_modbus(body))
        lines.append(f"TX | {frame.hex(' ')}")
    # 6x Custom framed binary telemetry (header AA 55, counter byte[2] +1, constant 0x10, varying u16le payload, CRC16-CCITT-FALSE BE)
    sensor_samples = [1000, 1082, 1045, 1190, 1120, 1275]
    for seq, payload_val in enumerate(sensor_samples):
        body = bytes([0xAA, 0x55, seq & 0xFF, 0x10]) + struct.pack("<H", payload_val)
        frame = body + struct.pack(">H", crc16_ccitt_false(body))
        lines.append(f"RX | {frame.hex(' ')}")
    # 1x Stray noise/outlier frame
    lines.append("NOISE | de ad be ef 01")

    serial_log = tmp_path / "mixed_bus.txt"
    serial_log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    out_html = tmp_path / "bus_clusters.html"
    ksy_dir = tmp_path / "ksy_out"

    res = cluster_bus_frames(serial_log, min_cluster_size=2, out_html=out_html, out_ksy_dir=ksy_dir)
    assert res["total_frames"] == 16
    assert res["cluster_count"] == 3
    assert res["outlier_frame_count"] == 1

    by_id = {c["cluster_id"]: c for c in res["clusters"]}
    assert "framed_aa55_len8" in by_id
    assert "modbus_rtu_fc03_len8" in by_id
    assert "modbus_rtu_fc06_len8" in by_id

    # Verify custom AA 55 cluster detected header, +1 counter, constant, varying payload, and CRC16-CCITT-FALSE BE
    aa55 = by_id["framed_aa55_len8"]
    assert aa55["header_hex"] == "aa55"
    assert aa55["crc_tail"]["algorithm"] == "crc16_ccitt_false_be"
    assert aa55["crc_tail"]["match_rate"] == 1.0
    role_by_idx = {r["byte_index"]: r["role"] for r in aa55["byte_roles"]}
    assert role_by_idx[0] == "header" and role_by_idx[1] == "header"
    assert role_by_idx[2] == "counter"
    assert role_by_idx[3] == "constant"
    assert role_by_idx[4] == "varying_payload"
    assert role_by_idx[6] == "checksum" and role_by_idx[7] == "checksum"
    assert Path(aa55["candidate_parser"]["ksy_file"]).is_file()

    # Verify Modbus FC03 cluster CRC
    mb03 = by_id["modbus_rtu_fc03_len8"]
    assert mb03["crc_tail"]["algorithm"] == "crc16_modbus_le"

    # Zero-CDN offline HTML+SVG check
    assert out_html.is_file()
    html_txt = out_html.read_text(encoding="utf-8")
    assert "framed_aa55_len8" in html_txt
    assert "<svg" in html_txt
    stripped_ns = html_txt.replace('xmlns="http://www.w3.org/2000/svg"', "")
    assert "http://" not in stripped_ns and "https://" not in stripped_ns

    # 2. SocketCAN candump log with two arbitration IDs (0x181 and 0x281)
    can_lines = []
    for i in range(5):
        can_lines.append(f"(1700000000.{100 + i:03d}) can0 181#AA{i:02X}{(200 + i * 17) & 0xFF:02X}00{(50 + i * 3):02X}0000FF")
        can_lines.append(f"(1700000000.{200 + i:03d}) can0 281#5501{(i * 2) & 0xFF:02X}{(10 + i * 9) & 0xFF:02X}")
    can_log = tmp_path / "can_capture.log"
    can_log.write_text("\n".join(can_lines) + "\n", encoding="utf-8")

    can_res = cluster_bus_frames(can_log)
    assert can_res["buses_detected"] == ["can"]
    assert can_res["cluster_count"] == 2
    can_by_id = {c["can_id"]: c for c in can_res["clusters"]}
    assert {"0x181", "0x281"} <= set(can_by_id.keys())
    c181_roles = {r["byte_index"]: r["role"] for r in can_by_id["0x181"]["byte_roles"]}
    assert c181_roles[0] == "header"
    assert c181_roles[1] == "counter"
    c281_roles = {r["byte_index"]: r["role"] for r in can_by_id["0x281"]["byte_roles"]}
    assert c281_roles[2] == "counter"  # step(+2) counter!


def test_cli_and_mcp_fw_diff_and_bus_cluster_within_12kb_schema_budget(tmp_path: Path) -> None:
    fw1, fw2 = _build_cortex_m_fw_pair(tmp_path)
    ws = tmp_path / "re_ws"
    fw_html = tmp_path / "cli_fw.html"

    # CLI fw-diff
    p_fw = subprocess.run(
        [
            sys.executable,
            "-m",
            "agent_re_flow.cli",
            "fw-diff",
            str(fw1),
            str(fw2),
            "--block-size",
            "256",
            "--out-html",
            str(fw_html),
            "--workspace",
            str(ws),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_fw.returncode == 0, p_fw.stderr
    fw_cli = json.loads(p_fw.stdout)
    assert fw_cli["summary"]["vector_slots_changed"] == 3
    assert fw_cli["evidence_id"].startswith("EV-")
    assert fw_html.is_file()

    # CLI bus-cluster
    can_log = tmp_path / "cli_can.log"
    can_log.write_text(
        "\n".join(f"(1700000001.{i:03d}) can0 301#01{i:02X}{(10 + i * 5):02X}FF" for i in range(4)) + "\n",
        encoding="utf-8",
    )
    bc_html = tmp_path / "cli_bc.html"
    p_bc = subprocess.run(
        [
            sys.executable,
            "-m",
            "agent_re_flow.cli",
            "bus-cluster",
            str(can_log),
            "--out-html",
            str(bc_html),
            "--workspace",
            str(ws),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_bc.returncode == 0, p_bc.stderr
    bc_cli = json.loads(p_bc.stdout)
    assert bc_cli["cluster_count"] == 1
    assert bc_cli["evidence_id"].startswith("EV-")
    assert bc_html.is_file()

    # MCP server: 29 curated tools strictly < 12 KB (12,288 B) budget!
    assert len(TOOLS) == 29
    sz = schema_size_bytes()
    assert sz < 12_288, f"MCP schema exceeded 12 KB budget: {sz} B"

    r_fw = handle_rpc_request(
        {
            "jsonrpc": "2.0",
            "id": 501,
            "method": "tools/call",
            "params": {"name": "fw_diff", "arguments": {"firmware_a": str(fw1), "firmware_b": str(fw2)}},
        }
    )
    assert r_fw and r_fw["result"]["isError"] is False
    assert json.loads(r_fw["result"]["content"][0]["text"])["summary"]["entropy_delta_zone_count"] >= 1

    r_bc = handle_rpc_request(
        {
            "jsonrpc": "2.0",
            "id": 502,
            "method": "tools/call",
            "params": {"name": "bus_cluster", "arguments": {"target": str(can_log)}},
        }
    )
    assert r_bc and r_bc["result"]["isError"] is False
    assert json.loads(r_bc["result"]["content"][0]["text"])["cluster_count"] == 1
