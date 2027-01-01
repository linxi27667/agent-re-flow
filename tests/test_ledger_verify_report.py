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

    # Round-trip inverse check
    rt_mod = tmp_path / "codec.py"
    rt_mod.write_text(
        "def enc(buf: bytes) -> bytes:\n"
        "    return bytes(b ^ 0x5A for b in buf)\n"
        "def dec(buf: bytes) -> bytes:\n"
        "    return bytes(b ^ 0x5A for b in buf)\n",
        encoding="utf-8",
    )
    rt_vec = tmp_path / "rt_vectors.json"
    rt_vec.write_text(
        json.dumps([{"name": "rt1", "args": [{"hex": "0102ff"}], "expected": {"hex": "5b58a5"}}]),
        encoding="utf-8",
    )
    rt_res = verify_rebuild_vectors(rt_mod, "enc", rt_vec, roundtrip_func="dec")
    assert rt_res["all_passed"] is True
    assert rt_res["roundtrip_all_passed"] is True


def test_new_claim_types_and_handoff_knowledge_graph(pe64_path: Path, tmp_path: Path) -> None:
    ws = tmp_path / "kg_ws"
    # has_bytes at exact offset (AES S-Box starts at 0x400 in synthetic PE64)
    assert verify_claim(pe64_path, "has_bytes", "0x400:637c777b", workspace=ws)["status"] == "VERIFIED"
    assert verify_claim(pe64_path, "has_bytes", "0x400:deadbeef", workspace=ws)["status"] == "REFUTED"
    # has_capability
    assert verify_claim(pe64_path, "has_capability", "crypto/symmetric-block", workspace=ws)["status"] == "VERIFIED"
    # has_export (synthetic PE64 has no exports -> REFUTED)
    assert verify_claim(pe64_path, "has_export", "NoSuchExport", workspace=ws)["status"] == "REFUTED"
    # pe_rsrc_id (synthetic PE64 has no .rsrc -> REFUTED)
    assert verify_claim(pe64_path, "pe_rsrc_id", "32813", workspace=ws)["status"] == "REFUTED"
    # exposure_max_score (synthetic PE64 has score >= 40)
    assert verify_claim(pe64_path, "exposure_max_score", "100", workspace=ws)["status"] == "VERIFIED"
    assert verify_claim(pe64_path, "exposure_max_score", "10", workspace=ws)["status"] == "REFUTED"

    ledger = EvidenceLedger(ws)
    ledger.annotate(str(pe64_path), "0x400", "aes_sbox_table", note="Forward S-Box")
    ledger.add_unknown("dynamic_key", "Key schedule not yet traced dynamically", next_action="rea run analyze")
    md_out = tmp_path / "HANDOFF.md"
    ho = ledger.export_handoff(out_md=md_out)
    assert md_out.is_file()
    assert len(ho["verified_facts"]) == 3
    assert len(ho["refuted_claims"]) == 4
    assert "aes_sbox_table" in ho["handoff_markdown"]
    assert "dynamic_key" in ho["handoff_markdown"]


def test_zero_cdn_html_svg_and_markdown_report(pe64_path: Path, tmp_path: Path) -> None:
    ws = tmp_path / "rep_ws"
    verify_claim(pe64_path, "format_is", "pe", workspace=ws)
    out = tmp_path / "rep"
    res = generate_investigation_report(pe64_path, out, workspace=ws, ai_pack=True)
    html_p = Path(res["html_report"])
    md_p = Path(res["markdown_report"])
    json_p = Path(res["evidence_json"])
    assert html_p.is_file() and md_p.is_file() and json_p.is_file()

    html_txt = html_p.read_text(encoding="utf-8")
    assert "<svg" in html_txt
    assert "Toolchains &amp; Packers" in html_txt
    assert "Behavioral Capability Matrix" in html_txt
    assert "Verified Ledger Facts" in html_txt
    assert 'id="dossier-search"' in html_txt
    assert "<details" in html_txt
    # Zero CDN guarantee: no external URLs, stylesheets, or remote scripts (ignoring XML svg namespace)
    stripped_ns = html_txt.replace('xmlns="http://www.w3.org/2000/svg"', "")
    assert "http://" not in stripped_ns and "https://" not in stripped_ns
    assert "<script src=" not in html_txt.lower()
    assert 'rel="stylesheet"' not in html_txt.lower()
    assert "Explicit Unknowns" in html_txt

    pack_dir = Path(res["ai_pack_dir"])
    assert pack_dir.is_dir()
    for fname in ("AGENTS.md", "INDEX.md", "strings.txt", "imports_exports.json", "capabilities.json"):
        assert (pack_dir / fname).is_file(), f"Missing AI pack file: {fname}"
