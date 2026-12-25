"""Tests for Evidence Ledger, mechanical Claim Verifier, Differential Rebuild Oracle, and HTML+SVG reports."""

from __future__ import annotations

import json
from pathlib import Path

from agent_re_flow.ledger import EvidenceLedger, verify_claim, verify_rebuild_vectors
from agent_re_flow.report import generate_investigation_report


def test_evidence_ledger_and_mechanical_claim_verification(
    pe64_path: Path,
    cortex_m_hex_path: Path,
    modbus_capture_path: Path,
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws"
    ledger = EvidenceLedger(ws)
    ev = ledger.record(tool="triage", target=str(pe64_path), backend="builtin", data={"kind": "pe"})
    assert ev["evidence_id"].startswith("EV-")

    v_ok = verify_claim(pe64_path, "has_import", "CreateFileW", workspace=ws)
    assert v_ok["status"] == "VERIFIED"

    v_crypto = verify_claim(pe64_path, "has_crypto", "AES_SBOX", workspace=ws)
    assert v_crypto["status"] == "VERIFIED"

    v_refuted = verify_claim(pe64_path, "has_import", "NonExistentEvilApi", workspace=ws)
    assert v_refuted["status"] == "REFUTED"

    v_fw = verify_claim(cortex_m_hex_path, "cortex_m_reset", "0x8000101", workspace=ws)
    assert v_fw["status"] == "VERIFIED"

    v_proto = verify_claim(modbus_capture_path, "protocol_checksum", "crc16_modbus", workspace=ws)
    assert v_proto["status"] == "VERIFIED"

    listed = ledger.list_entries()
    assert listed["evidence_count"] == 1
    assert listed["claim_count"] == 5


def test_differential_rebuild_oracle(tmp_path: Path) -> None:
    mod_file = tmp_path / "rebuilt_crc.py"
    mod_file.write_text(
        "def checksum_xor(buf: bytes) -> int:\n"
        "    acc = 0\n"
        "    for b in buf:\n"
        "        acc ^= b\n"
        "    return acc\n",
        encoding="utf-8",
    )
    vec_file = tmp_path / "vectors.json"
    vec_file.write_text(
        json.dumps(
            [
                {"name": "vec1", "args": [{"hex": "010203"}], "expected": 0},
                {"name": "vec2", "args": [{"hex": "fe0105"}], "expected": 0xFE ^ 0x01 ^ 0x05},
            ]
        ),
        encoding="utf-8",
    )
    res = verify_rebuild_vectors(mod_file, "checksum_xor", vec_file)
    assert res["all_passed"] is True
    assert res["passed"] == 2 and res["total"] == 2


def test_zero_cdn_html_svg_and_markdown_report(pe64_path: Path, tmp_path: Path) -> None:
    out = tmp_path / "rep"
    res = generate_investigation_report(pe64_path, out)
    html_p = Path(res["html_report"])
    md_p = Path(res["markdown_report"])
    json_p = Path(res["evidence_json"])
    assert html_p.is_file() and md_p.is_file() and json_p.is_file()

    html_txt = html_p.read_text(encoding="utf-8")
    assert "<svg" in html_txt
    # Zero CDN guarantee: no external script/stylesheet/CDN URLs (ignoring XML svg namespace)
    stripped_ns = html_txt.replace('xmlns="http://www.w3.org/2000/svg"', "")
    assert "http://" not in stripped_ns and "https://" not in stripped_ns
    assert "<script" not in html_txt.lower()
    assert "Explicit Unknowns" in html_txt
