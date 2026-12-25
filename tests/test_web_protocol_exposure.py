"""Tests for Web/Electron ASAR analysis, binary protocol CRC inference, and blue-team exposure auditing."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from agent_re_flow.exposure_audit import audit_exposure
from agent_re_flow.protocol import infer_protocol
from agent_re_flow.web_electron import analyze_web_or_electron


def test_electron_asar_inspect_and_extract(asar_path: Path, tmp_path: Path) -> None:
    out_dir = tmp_path / "unpacked"
    res = analyze_web_or_electron(asar_path, extract_dir=out_dir)
    assert res["kind"] == "electron_asar"
    assert res["extraction"]["extracted_count"] == 2
    assert (out_dir / "dist" / "main.js").is_file()
    assert len(res["js_findings"]) == 1
    js = res["js_findings"][0]
    assert "vault:unlock" in js["electron_ipc_channels"]
    assert "https://api.app.invalid/v2/license" in js["urls"]
    assert "X-Signature" in js["auth_and_custom_headers"]
    assert "main.js.map" in js["source_maps"]


def test_protocol_modbus_and_xmodem_inference_and_dissector(
    modbus_capture_path: Path,
    xmodem_capture_path: Path,
    tmp_path: Path,
) -> None:
    dissector_py = tmp_path / "modbus_dissector.py"
    res = infer_protocol(modbus_capture_path, scaffold_out=dissector_py)
    assert res["frame_count"] == 6
    assert res["common_prefix_hex"] == "fe01"
    assert res["best_checksum"]["algorithm"] == "crc16_modbus_le"
    assert res["best_checksum"]["match_rate"] == 1.0
    roles = {f["byte_index"]: f["role"] for f in res["field_layout"]}
    assert roles[2] == "counter(+1)"

    # Dynamically import the generated dissector and validate a captured frame
    assert dissector_py.is_file()
    spec = importlib.util.spec_from_file_location("gen_dissector", dissector_py)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    sample_bytes = bytes.fromhex(res["sample_frames"][0]["hex"])
    parsed = mod.parse_frame(sample_bytes)
    assert parsed["prefix_ok"] is True
    assert parsed["checksum_ok"] is True

    # Test CRC-16/XMODEM big-endian detection
    xres = infer_protocol(xmodem_capture_path)
    assert xres["best_checksum"]["algorithm"] == "crc16_xmodem_be"
    assert xres["best_checksum"]["match_rate"] == 1.0


def test_blue_team_exposure_audit(pe64_path: Path, asar_path: Path) -> None:
    pe_exp = audit_exposure(pe64_path)
    codes = {f["code"] for f in pe_exp["findings"]}
    assert "HARDCODED_SECRET_HINT" in codes
    assert "PE_PDB_PATH_LEAK" in codes
    assert pe_exp["exposure_score"] >= 40
    assert pe_exp["hardening_grade"] in ("C", "D", "F")

    asar_exp = audit_exposure(asar_path)
    acodes = {f["code"] for f in asar_exp["findings"]}
    assert "ELECTRON_ASAR_PLAIN" in acodes
    assert "ELECTRON_SOURCEMAPS_SHIPPED" in acodes
