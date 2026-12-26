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


def test_blue_team_exposure_audit(pe64_path: Path, asar_path: Path, tmp_path: Path) -> None:
    sarif_p = tmp_path / "pe_audit.sarif"
    pe_exp = audit_exposure(pe64_path, sarif_out=sarif_p)
    codes = {f["code"] for f in pe_exp["findings"]}
    assert "HARDCODED_SECRET_HINT" in codes
    assert "PE_PDB_PATH_LEAK" in codes
    assert pe_exp["exposure_score"] >= 40
    assert pe_exp["hardening_grade"] in ("C", "D", "F")
    assert "score_scope" in pe_exp and pe_exp["known_coverage_gaps"]
    assert sarif_p.is_file()

    import json

    sarif = json.loads(sarif_p.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "agent-re-flow"
    assert len(sarif["runs"][0]["results"]) == pe_exp["finding_count"]

    asar_exp = audit_exposure(asar_path)
    acodes = {f["code"] for f in asar_exp["findings"]}
    assert "ELECTRON_ASAR_PLAIN" in acodes
    assert "ELECTRON_SOURCEMAPS_SHIPPED" in acodes

    # Release directory audit with sidecar leak detection
    rel_dir = tmp_path / "release_pkg"
    rel_dir.mkdir()
    (rel_dir / "app.pdb").write_bytes(b"pdb")
    (rel_dir / ".env").write_text("TOKEN=fake\n", encoding="utf-8")
    (rel_dir / "app.exe").write_bytes(pe64_path.read_bytes())
    dir_exp = audit_exposure(rel_dir)
    assert dir_exp["kind"] == "release_directory"
    dcodes = {f["code"] for f in dir_exp["findings"]}
    assert "RELEASE_SECRET_SIDECAR" in dcodes
    assert "RELEASE_DEBUG_SIDECAR" in dcodes

    # CLI --max-exposure gate exits 2 when exceeded
    import subprocess
    import sys

    proc = subprocess.run(
        [sys.executable, "-m", "agent_re_flow.cli", "exposure", str(pe64_path), "--max-exposure", "10"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 2


def test_protocol_pcapng_new_crcs_labeled_actions_and_ksy(tmp_path: Path) -> None:
    import json
    import struct

    from agent_re_flow.protocol import crc8, crc16_usb, neg_sum8

    # 1. PCAPNG USBPcap capture with crc16_usb_le
    shb = struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    idb = struct.pack("<IIHHII", 0x00000001, 20, 249, 0, 65535, 20)
    pcapng_buf = bytearray(shb + idb)
    for i in range(5):
        body = bytes([0x5A, 0x10, i, 0x20 + i])
        frame = body + struct.pack("<H", crc16_usb(body))
        hdr = bytearray(27)
        struct.pack_into("<H", hdr, 0, 27)
        pkt = bytes(hdr) + frame
        pad = (4 - (len(pkt) % 4)) % 4
        btotal = 28 + len(pkt) + pad + 4
        pcapng_buf += struct.pack("<IIIIIII", 0x00000006, btotal, 0, 0, i * 500, len(pkt), len(pkt))
        pcapng_buf += pkt + b"\x00" * pad + struct.pack("<I", btotal)
    cap_p = tmp_path / "usb_crc.pcapng"
    cap_p.write_bytes(bytes(pcapng_buf))
    ksy_p = tmp_path / "usb_proto.ksy"
    res = infer_protocol(cap_p, ksy_out=ksy_p)
    assert res["best_checksum"]["algorithm"] == "crc16_usb_le"
    assert res["best_checksum"]["match_rate"] == 1.0
    assert ksy_p.is_file()
    ksy_txt = ksy_p.read_text(encoding="utf-8")
    assert "meta:" in ksy_txt and "seq:" in ksy_txt and "checksum_crc16_usb_le" in ksy_txt

    # 2. Check new 8-bit checksums (neg_sum8 & crc8)
    neg_lines = []
    c8_lines = []
    for i in range(5):
        b = bytes([0xA5, i, 0x10 + i * 2])
        neg_lines.append((b + bytes([neg_sum8(b)])).hex())
        c8_lines.append((b + bytes([crc8(b)])).hex())
    p_neg = tmp_path / "neg.txt"
    p_neg.write_text("\n".join(neg_lines), encoding="utf-8")
    assert infer_protocol(p_neg)["best_checksum"]["algorithm"] == "neg_sum8"
    p_c8 = tmp_path / "c8.txt"
    p_c8.write_text("\n".join(c8_lines), encoding="utf-8")
    assert infer_protocol(p_c8)["best_checksum"]["algorithm"] == "crc8"

    # 3. Labeled-action differential inference (LOO linear fit vs lookup table)
    records = []
    for duty in (10, 25, 50, 75):
        body = bytes([0x5A, 0x10, duty * 2])
        records.append({"label": "fan", "value": duty, "hex": (body + bytes([neg_sum8(body)])).hex()})
    for mode, code in ((1, 0x11), (2, 0x22), (3, 0x47)):
        body = bytes([0x5A, 0x30, mode_code := code])
        _ = mode_code
        records.append({"label": "mode", "value": mode, "hex": (body + bytes([neg_sum8(body)])).hex()})
    lbl_p = tmp_path / "actions.json"
    lbl_p.write_text(json.dumps(records), encoding="utf-8")
    lres = infer_protocol(lbl_p)
    la = lres["labeled_actions"]
    assert la["discriminators"]
    fan_fields = la["actions"]["fan"]["fields"]
    assert any(f["model"] == "linear_loo_verified" and abs(f["slope"] - 2.0) < 0.01 for f in fan_fields)
    mode_fields = la["actions"]["mode"]["fields"]
    assert any(f["model"] == "lookup_table" and f["table"]["3"] == "0x47" for f in mode_fields)

    # 4. Interior self-zeroed checksum detection (use non-commutative crc8 so trailing byte doesn't trivially match)
    int_lines = []
    for i in range(5):
        buf = bytearray([0xAA, 0x00, i, 0x20 + i, 0x55])
        buf[1] = crc8(bytes(buf))
        int_lines.append(bytes(buf).hex())
    p_int = tmp_path / "interior.txt"
    p_int.write_text("\n".join(int_lines), encoding="utf-8")
    ires = infer_protocol(p_int)
    assert ires["best_checksum"] is not None
    assert ires["best_checksum"]["placement"] == "interior_zero_self"
    assert ires["best_checksum"]["checksum_offset"] == 1
    assert ires["best_checksum"]["algorithm"] == "crc8"
