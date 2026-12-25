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
