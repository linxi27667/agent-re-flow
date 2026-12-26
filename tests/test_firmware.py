"""Tests for embedded MCU & IoT firmware analysis (Cortex-M HEX, ESP-IDF, signatures, MMIO, hints)."""

from __future__ import annotations

import json
from pathlib import Path

from agent_re_flow.firmware import analyze_firmware


def test_cortex_m_intel_hex_and_mcu_hints_export(cortex_m_hex_path: Path, tmp_path: Path) -> None:
    hints_out = tmp_path / "re_hardware_hints.json"
    res = analyze_firmware(cortex_m_hex_path, export_mcu_hints_path=hints_out)
    assert res["container_format"] == "intel_hex"
    assert res["load_base"] == "0x8000000"
    assert res["inferred_architecture"] == "ARM Cortex-M (Thumb)"

    vt = res["cortex_m_vector_table"]
    assert vt["detected"] is True
    assert vt["initial_msp"] == "0x20020000"
    assert vt["reset_handler"] == "0x8000101"

    sigs = {s["signature"] for s in res["embedded_signatures"]}
    assert "GZIP" in sigs

    mmio_domains = {m["peripheral_domain"] for m in res["mmio_peripheral_hints"]}
    assert "STM32_AHB1_GPIO" in mmio_domains
    assert "STM32_APB2" in mmio_domains
    assert "CORTEX_M_SCS" in mmio_domains

    assert hints_out.is_file()
    payload = json.loads(hints_out.read_text(encoding="utf-8"))
    assert payload["schema"] == "agent-re-flow/mcu-hints/v1"
    assert "agent-mcu-flow" in payload["compatible_with"]


def test_esp_idf_header_and_partition_table(esp_idf_bin_path: Path) -> None:
    res = analyze_firmware(esp_idf_bin_path)
    assert res["esp_idf"]["app_header"]["detected"] is True
    assert res["esp_idf"]["app_header"]["chip_name"] == "ESP32-S3"
    assert res["esp_idf"]["partition_table_detected"] is True
    names = [p["name"] for p in res["esp_idf"]["partitions"]]
    assert "nvs" in names and "factory" in names


def test_srec_decoding_rtos_and_safe_carving(tmp_path: Path) -> None:
    import gzip
    import zlib

    # Build a synthetic Motorola S-Record image with Cortex-M banner + RTOS markers + embedded GZIP & ZLIB
    payload = bytearray(b"\xff" * 64)
    markers = b"FreeRTOS pxCurrentTCB xTaskCreate lwip_ tcp_pcb "
    payload.extend(markers)
    gz_blob = gzip.compress(b"EMBEDDED_CONFIG=baud=115200;mode=auto\n")
    zl_blob = zlib.compress(b"ZLIB_PAYLOAD_" * 40)
    payload.extend(b"\x00" * 8)
    payload.extend(gz_blob)
    payload.extend(b"\x00" * 8)
    payload.extend(zl_blob)

    # Encode as S3 (32-bit address 0x08000000)
    def _s3_line(addr: int, data: bytes) -> str:
        body = bytes([4 + len(data) + 1]) + addr.to_bytes(4, "big") + data
        ck = (~sum(body)) & 0xFF
        return "S3" + (body + bytes([ck])).hex().upper()

    lines = ["S00600004844521B"]
    for off in range(0, len(payload), 16):
        lines.append(_s3_line(0x08000000 + off, bytes(payload[off : off + 16])))
    lines.append("S70508000000F2")

    srec_path = tmp_path / "ctrl.srec"
    srec_path.write_text("\n".join(lines) + "\n", encoding="ascii")

    carve_dir = tmp_path / "carved"
    res = analyze_firmware(srec_path, carve_dir=carve_dir)
    assert res["container_format"] == "srec"
    assert res["load_base"] == "0x8000000"
    rtos_names = {r["name"] for r in res["rtos_middleware"]}
    assert "FreeRTOS" in rtos_names and "LwIP" in rtos_names
    assert res["carving"]["carved_count"] >= 2
    carved_contents = [Path(c["out_file"]).read_bytes() for c in res["carving"]["carved_files"]]
    assert any(b"EMBEDDED_CONFIG=baud=115200" in b for b in carved_contents)
    assert any(b"ZLIB_PAYLOAD_" in b for b in carved_contents)

    # Verify decompression-cap safety against larger streams
    from agent_re_flow.firmware import carve_embedded_payloads

    big_gz = gzip.compress(b"A" * 50_000)
    cap_dir = tmp_path / "carved_cap"
    cap_res = carve_embedded_payloads(
        big_gz,
        [{"offset": 0, "signature": "GZIP"}],
        cap_dir,
        max_output_bytes=1024,
    )
    assert cap_res["carved_count"] == 1
    assert cap_res["carved_files"][0]["size_bytes"] == 1024
    assert cap_res["carved_files"][0]["truncated_at_cap"] is True
