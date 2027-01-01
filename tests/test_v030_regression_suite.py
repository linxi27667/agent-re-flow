"""Comprehensive v0.3.0 multi-format synthetic binary regression fixture suite.

Exercises synthetic PE, ELF, WASM, Intel HEX, Motorola S-Record, UF2, ASAR, and
PCAPNG/USBPcap fixtures end-to-end across:
  - triage & capabilities
  - firmware decoding, RTOS detection, safe carving & MCU hints
  - protocol CRC/field-layout inference & Kaitai .ksy export
  - blue-team exposure audit & SARIF 2.1.0 export
  - unified decompiler bridge (honest probing, offline Rizin/objdump/Ghidra parsers, Frida templates)
  - interactive zero-CDN single-file HTML+SVG engineering dossier
  - low-token (<12 KB) 25-tool MCP server & CLI entry points
"""

from __future__ import annotations

import gzip
import json
import struct
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

import pytest

from agent_re_flow import __version__
from agent_re_flow.binary_parser import triage_artifact
from agent_re_flow.decompiler_bridge import (
    SUPPORTED_HOOK_TEMPLATES,
    generate_hook_template,
    parse_ghidra_headless_json,
    parse_objdump_disasm,
    parse_rizin_disasm_json,
    parse_rizin_functions_json,
    parse_rizin_strings_json,
    probe_decompiler_backends,
    query_decompiler,
)
from agent_re_flow.exposure_audit import audit_exposure
from agent_re_flow.firmware import analyze_firmware
from agent_re_flow.ledger import EvidenceLedger, verify_claim
from agent_re_flow.mcp_server import TOOLS, handle_rpc_request, schema_size_bytes
from agent_re_flow.protocol import crc16_usb, infer_protocol
from agent_re_flow.report import generate_investigation_report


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


def _build_wasm(path: Path) -> Path:
    buf = bytearray(b"\x00asm" + struct.pack("<I", 1))
    name_sec = _wasm_name("name") + b"\x00\x00"
    buf += b"\x00" + _leb128(len(name_sec)) + name_sec
    sm_sec = _wasm_name("sourceMappingURL") + _wasm_name("bundle.wasm.map")
    buf += b"\x00" + _leb128(len(sm_sec)) + sm_sec
    dbg_sec = _wasm_name(".debug_line") + b"\x01\x02\x03"
    buf += b"\x00" + _leb128(len(dbg_sec)) + dbg_sec
    imp_body = _leb128(1) + _wasm_name("env") + _wasm_name("libusb_bulk_transfer") + b"\x00" + _leb128(0)
    buf += b"\x02" + _leb128(len(imp_body)) + imp_body
    exp_body = _leb128(1) + _wasm_name("compute_frame") + b"\x00" + _leb128(0)
    buf += b"\x07" + _leb128(len(exp_body)) + exp_body
    path.write_bytes(bytes(buf))
    return path


def _build_srec(path: Path) -> Path:
    payload = bytearray(b"\xff" * 64)
    # Cortex-M vector table at offset 0
    struct.pack_into(
        "<16I",
        payload,
        0,
        0x20020000,
        0x08000101,
        0x08000121,
        0x08000141,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0x08000151,
        0,
        0,
        0x08000155,
        0x08000161,
    )
    payload.extend(b"FreeRTOS pxCurrentTCB xTaskCreate lwip_ tcp_pcb ")
    payload.extend(b"\x00" * 4)
    payload.extend(gzip.compress(b"FW_CFG_V3=mode=safe;baud=115200\n"))
    payload.extend(b"\x00" * 4)
    payload.extend(zlib.compress(b"TELEMETRY_TABLE_" * 16))

    def _s3(addr: int, data: bytes) -> str:
        body = bytes([4 + len(data) + 1]) + addr.to_bytes(4, "big") + data
        ck = (~sum(body)) & 0xFF
        return "S3" + (body + bytes([ck])).hex().upper()

    lines = ["S00600004844521B"]
    for off in range(0, len(payload), 16):
        lines.append(_s3(0x08000000 + off, bytes(payload[off : off + 16])))
    lines.append("S70508000000F2")
    path.write_text("\n".join(lines) + "\n", encoding="ascii")
    return path


def _build_uf2(path: Path) -> Path:
    payload = struct.pack(
        "<16I",
        0x20040000,
        0x10000101,
        0x10000121,
        0x10000141,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0x10000151,
        0,
        0,
        0x10000155,
        0x10000161,
    ) + b"FreeRTOS RP2040_SENSOR_NODE\x00"
    blk = bytearray(512)
    struct.pack_into("<8I", blk, 0, 0x0A324655, 0x9E5D5157, 0x00002000, 0x10000000, len(payload), 0, 1, 0xE48BFF56)
    blk[32 : 32 + len(payload)] = payload
    struct.pack_into("<I", blk, 508, 0x0AB16F30)
    path.write_bytes(bytes(blk))
    return path


def _build_pcapng_usbpcap(path: Path) -> Path:
    shb = struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    idb = struct.pack("<IIHHII", 0x00000001, 20, 249, 0, 65535, 20)
    out = bytearray(shb + idb)
    for seq in range(6):
        opcode = 0x11 if seq % 2 == 0 else 0x22
        body = bytes([0x5A, 0xA5, seq, opcode, 0x10 + seq * 3, 0x40 + seq])
        frame = body + struct.pack("<H", crc16_usb(body))
        hdr = bytearray(27)
        struct.pack_into("<H", hdr, 0, 27)
        pkt = bytes(hdr) + frame
        pad = (4 - (len(pkt) % 4)) % 4
        btotal = 28 + len(pkt) + pad + 4
        out += struct.pack("<IIIIIII", 0x00000006, btotal, 0, 0, seq * 1000, len(pkt), len(pkt))
        out += pkt + b"\x00" * pad + struct.pack("<I", btotal)
    path.write_bytes(bytes(out))
    return path


@pytest.fixture
def multi_format_suite(
    pe64_path: Path,
    elf64_path: Path,
    cortex_m_hex_path: Path,
    asar_path: Path,
    tmp_path: Path,
) -> dict[str, Path]:
    return {
        "pe": pe64_path,
        "elf": elf64_path,
        "wasm": _build_wasm(tmp_path / "sensor.wasm"),
        "firmware_hex": cortex_m_hex_path,
        "firmware_srec": _build_srec(tmp_path / "ctrl_v3.srec"),
        "firmware_uf2": _build_uf2(tmp_path / "node_rp2040.uf2"),
        "asar": asar_path,
        "pcapng": _build_pcapng_usbpcap(tmp_path / "usb_bus.pcapng"),
    }


def test_multi_format_end_to_end_triage_exposure_sarif_and_html_dossier(
    multi_format_suite: dict[str, Path],
    tmp_path: Path,
) -> None:
    """Verify all 8 synthetic formats across triage, exposure/SARIF, firmware/protocol, and HTML dossier."""
    for expected_kind, artifact in multi_format_suite.items():
        tri = triage_artifact(artifact)
        assert tri["kind"] == expected_kind, f"{artifact.name} misdetected as {tri['kind']}"
        assert tri["hashes"]["sha256"] and len(tri["hashes"]["sha256"]) == 64

        sarif_path = tmp_path / "sarif" / f"{expected_kind}.sarif"
        exp = audit_exposure(artifact, sarif_out=sarif_path)
        assert sarif_path.is_file()
        sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
        assert sarif["version"] == "2.1.0"
        assert sarif["runs"][0]["tool"]["driver"]["version"] == __version__
        assert 0 <= int(exp["exposure_score"]) <= 100

        ws = tmp_path / "ws" / expected_kind
        verify_claim(artifact, "format_is", expected_kind, workspace=ws)
        verify_claim(artifact, "has_string", "__nonexistent_marker_xyz__", workspace=ws)
        ledger = EvidenceLedger(ws)
        ledger.annotate(str(artifact), "0x0", f"{expected_kind}_header", note="Regression test anchor")
        ledger.add_unknown("runtime_state", f"Dynamic check pending for {expected_kind}")

        rep_dir = tmp_path / "reports" / expected_kind
        rep = generate_investigation_report(artifact, rep_dir, workspace=ws)
        html_txt = Path(rep["html_report"]).read_text(encoding="utf-8")

        # Zero-CDN invariants across all 8 formats
        stripped_ns = html_txt.replace('xmlns="http://www.w3.org/2000/svg"', "")
        assert "http://" not in stripped_ns and "https://" not in stripped_ns
        assert "<script src=" not in html_txt.lower()
        assert 'rel="stylesheet"' not in html_txt.lower()

        # Interactive engineering dossier elements
        assert 'aria-label="Section and Memory Map"' in html_txt
        assert 'aria-label="Shannon Entropy Sparkline"' in html_txt
        assert "<polyline" in html_txt
        assert 'aria-label="Blue-Team Exposure Score Gauge"' in html_txt
        assert "SARIF Level" in html_txt
        assert 'id="dossier-search"' in html_txt
        assert "<details" in html_txt
        assert f"{expected_kind}_header" in html_txt
        assert "runtime_state" in html_txt

        if expected_kind == "pcapng":
            assert rep["has_protocol_visualization"] is True
            assert 'aria-label="Protocol Field Layout and CRC Diagram"' in html_txt
            assert "crc16_usb_le" in html_txt

    # Firmware-specific verification across HEX, SREC, and UF2
    hex_fw = analyze_firmware(multi_format_suite["firmware_hex"])
    assert hex_fw["container_format"] == "intel_hex"
    assert hex_fw["cortex_m_vector_table"]["detected"] is True

    srec_fw = analyze_firmware(multi_format_suite["firmware_srec"], carve_dir=tmp_path / "srec_carved")
    assert srec_fw["container_format"] == "srec"
    assert srec_fw["cortex_m_vector_table"]["detected"] is True
    assert srec_fw["carving"]["carved_count"] >= 2

    uf2_fw = analyze_firmware(multi_format_suite["firmware_uf2"])
    assert uf2_fw["container_format"] == "uf2"
    assert uf2_fw["uf2"]["family_ids"] == ["0xe48bff56"]
    assert uf2_fw["cortex_m_vector_table"]["detected"] is True

    # Protocol PCAPNG/USBPcap end-to-end check
    ksy_out = tmp_path / "usb_bus.ksy"
    proto = infer_protocol(multi_format_suite["pcapng"], ksy_out=ksy_out)
    assert proto["frame_count"] == 6
    assert proto["common_prefix_hex"] == "5aa5"
    assert proto["best_checksum"]["algorithm"] == "crc16_usb_le"
    assert ksy_out.is_file()


def test_decompiler_bridge_offline_parsers_honest_probing_and_budget(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify honest backend probe, offline Rizin/objdump/Ghidra parsers, and token-budget caps."""
    probe = probe_decompiler_backends()
    assert set(probe["backends"].keys()) == {"ghidra_headless", "ghidra_mcp", "rizin", "objdump", "frida"}
    assert probe["offline_parsers_ready"] == ["ghidra_json", "rizin_json", "objdump_text"]

    # 1. Rizin aflj / izj / pdfj deterministic parsers
    aflj = [
        {"name": f"sym.func_{i}", "offset": 0x1000 + i * 0x20, "size": 32, "nbbs": 2, "cc": 1, "calltype": "amd64"}
        for i in range(12)
    ]
    rz_fn = parse_rizin_functions_json(json.dumps(aflj), max_items=5)
    assert rz_fn["total_functions"] == 12
    assert rz_fn["truncated"] is True
    assert len(rz_fn["functions"]) == 5
    assert rz_fn["functions"][0]["address"] == "0x1000"

    izj = [
        {"vaddr": 0x2000, "paddr": 0x800, "length": 11, "section": ".rdata", "type": "ascii", "string": "MODBUS_INIT"},
        {"vaddr": 0x2020, "paddr": 0x820, "length": 9, "section": ".rdata", "type": "ascii", "string": "HEARTBEAT"},
    ]
    rz_str = parse_rizin_strings_json(json.dumps(izj), filter_text="modbus")
    assert rz_str["total_strings"] == 1
    assert rz_str["strings"][0]["value"] == "MODBUS_INIT"

    pdfj = {
        "name": "sym.parse_crc",
        "addr": 0x1040,
        "ops": [
            {"offset": 0x1040, "disasm": "push rbp", "type": "push"},
            {"offset": 0x1041, "disasm": "mov rbp, rsp", "type": "mov"},
            {"offset": 0x1044, "disasm": "call 0x1100", "type": "call", "jump": 0x1100},
            {"offset": 0x1049, "disasm": "ret", "type": "ret"},
        ],
    }
    rz_da = parse_rizin_disasm_json(json.dumps(pdfj), max_lines=3)
    assert rz_da["function"] == "sym.parse_crc"
    assert rz_da["truncated"] is True
    assert len(rz_da["disassembly"].splitlines()) == 3
    assert rz_da["control_flow_xrefs"][0]["to"] == "0x1100"

    # 2. objdump / llvm-objdump parser
    od_sample = (
        "\n0000000000001000 <parse_packet>:\n"
        "    1000: 55                    push   rbp\n"
        "    1001: 48 89 e5              mov    rbp,rsp\n"
        "    1004: c3                    ret\n"
        "\n0000000000001020 <crc16_step>:\n"
        "    1020: 31 c0                 xor    eax,eax\n"
        "    1022: c3                    ret\n"
    )
    od_res = parse_objdump_disasm(od_sample, symbol="crc16", max_lines=10)
    assert od_res["total_functions"] == 1
    assert od_res["functions"][0]["name"] == "crc16_step"
    assert "xor" in od_res["disassembly"]

    # 3. Ghidra headless JSON parser
    gh_payload = {
        "program": "sensor_ctrl.elf",
        "architecture": "ARM:LE:32:Cortex",
        "functions": [
            {
                "name": "decode_frame",
                "entry": "0x08000400",
                "size": 84,
                "signature": "int decode_frame(uint8_t *buf, int len)",
                "pseudocode": "int decode_frame(uint8_t *buf, int len) {\n  if (len < 4) return -1;\n  return buf[0] ^ buf[1];\n}",
            }
        ],
        "strings": [{"address": "0x08001000", "value": "CRC_OK", "xrefs": ["0x08000420"]}],
        "xrefs": [{"from": "0x08000420", "to": "0x08001000", "type": "DATA", "symbol": "s_CRC_OK"}],
    }
    gh_file = tmp_path / "ghidra_export.json"
    gh_file.write_text(json.dumps(gh_payload), encoding="utf-8")

    gh_parsed = parse_ghidra_headless_json(gh_payload, max_lines=3)
    assert gh_parsed["program"] == "sensor_ctrl.elf"
    assert gh_parsed["total_functions"] == 1
    assert gh_parsed["pseudocode_truncated"] is True
    assert len(gh_parsed["pseudocode"].splitlines()) == 3

    # Unified offline query auto-detection
    q_gh = query_decompiler(action="pseudocode", offline_input=gh_file, max_lines=20)
    assert q_gh["ok"] is True
    assert q_gh["backend_used"] == "ghidra(offline)"
    assert "decode_frame" in q_gh["data"]["pseudocode"]

    # Honest missing-backend handling (simulate environment with zero external tools)
    monkeypatch.setattr(
        "agent_re_flow.decompiler_bridge.probe_decompiler_backends",
        lambda: {
            "backends": {
                "ghidra_headless": {"available": False, "executable": None, "install_hint": "install ghidra"},
                "ghidra_mcp": {"available": False, "configured": False, "endpoint": None},
                "rizin": {"available": False, "executable": None, "install_hint": "install rizin"},
                "objdump": {"available": False, "executable": None, "install_hint": "install objdump"},
                "frida": {"available": False, "executable": None, "install_hint": "install frida"},
            },
            "available_static_backends": [],
            "recommended_static_backend": "none",
            "dynamic_frida_ready": False,
            "offline_parsers_ready": ["ghidra_json", "rizin_json", "objdump_text"],
        },
    )
    dummy_bin = tmp_path / "dummy.bin"
    dummy_bin.write_bytes(b"\x00" * 64)
    missing = query_decompiler(dummy_bin, action="functions", backend="auto")
    assert missing["ok"] is False
    assert missing["backend_used"] == "none"
    assert "No local decompiler/disassembler backend" in missing["error"]


def test_frida_hook_templates_cli_and_mcp_v030(multi_format_suite: dict[str, Path], tmp_path: Path) -> None:
    """Verify read-only Frida templates, CLI `decompile`/`hook-template`, and 25-tool MCP dispatch."""
    for kind in SUPPORTED_HOOK_TEMPLATES:
        out_js = tmp_path / f"{kind}.js"
        tpl = generate_hook_template(
            kind,
            module_name="comm_driver.dll",
            target_symbol="WriteFrame",
            offset="0x1234",
            arg_count=3,
            max_bytes=256,
            out_path=out_js,
        )
        assert tpl["ok"] is True
        assert tpl["read_only"] is True
        assert tpl["authorized_use_only"] is True
        assert out_js.is_file()
        script = tpl["script"]
        assert "Authorized Read-Only Frida Diagnostic Template" in script
        # Safety invariant: strictly passive read-only templates (no memory writes/patches)
        assert "writeByteArray" not in script
        assert "replace(" not in script

    # CLI tests for `decompile` and `hook-template`
    gh_fixture = tmp_path / "gh.json"
    gh_fixture.write_text(
        json.dumps({"program": "cli_test.elf", "functions": [{"name": "init_uart", "entry": "0x1000", "size": 16}]}),
        encoding="utf-8",
    )
    p_dc = subprocess.run(
        [
            sys.executable,
            "-m",
            "agent_re_flow.cli",
            "decompile",
            "--action",
            "functions",
            "--offline-input",
            str(gh_fixture),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_dc.returncode == 0, p_dc.stderr
    dc_out = json.loads(p_dc.stdout)
    assert dc_out["ok"] is True
    assert dc_out["data"]["functions"][0]["name"] == "init_uart"

    p_hk = subprocess.run(
        [
            sys.executable,
            "-m",
            "agent_re_flow.cli",
            "hook-template",
            "buffer_logger",
            "--module",
            "kernel32.dll",
            "--symbol",
            "WriteFile",
            "--max-bytes",
            "64",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_hk.returncode == 0, p_hk.stderr
    hk_out = json.loads(p_hk.stdout)
    assert hk_out["template_kind"] == "buffer_logger"
    assert "WriteFile" in hk_out["script"]

    # MCP server schema ceiling (< 12 KB) & new v0.3.0+ tools dispatch
    assert len(TOOLS) == 27
    assert schema_size_bytes() < 12_288

    def _call_mcp(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        resp = handle_rpc_request(
            {"jsonrpc": "2.0", "id": 100, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
        )
        assert resp and resp["result"]["isError"] is False, resp
        return json.loads(resp["result"]["content"][0]["text"])

    st = _call_mcp("decompile_query", {"action": "status"})
    assert st["ok"] is True and "backends" in st

    q = _call_mcp("decompile_query", {"action": "functions", "offline_input": str(gh_fixture)})
    assert q["ok"] is True and q["data"]["functions"][0]["name"] == "init_uart"

    hk = _call_mcp("generate_hook_template", {"template_kind": "native_trace", "target_symbol": "crc_calc"})
    assert hk["ok"] is True and "crc_calc" in hk["script"]

    # MCP dispatch across WASM, SREC, UF2, PCAPNG, and interactive dossier report
    wasm_tri = _call_mcp("triage_artifact", {"target": str(multi_format_suite["wasm"])})
    assert wasm_tri["kind"] == "wasm"

    uf2_fw = _call_mcp("analyze_firmware", {"target": str(multi_format_suite["firmware_uf2"])})
    assert uf2_fw["container_format"] == "uf2"

    pcap_pr = _call_mcp("infer_protocol", {"target": str(multi_format_suite["pcapng"])})
    assert pcap_pr["best_checksum"]["algorithm"] == "crc16_usb_le"

    rep = _call_mcp(
        "generate_report",
        {"target": str(multi_format_suite["pcapng"]), "out_dir": str(tmp_path / "mcp_rep")},
    )
    assert rep["has_protocol_visualization"] is True
    assert Path(rep["html_report"]).is_file()


def test_offline_rizin_objdump_queries_and_ledger_protocol_dossier(
    pe64_path: Path,
    modbus_capture_path: Path,
    tmp_path: Path,
) -> None:
    """Verify offline Rizin/objdump query auto-detection, validation errors, and ledger-backed protocol SVG."""
    rz_aflj_p = tmp_path / "aflj.json"
    rz_aflj_p.write_text(json.dumps([{"name": "sym.main", "offset": 0x401000, "size": 64, "nbbs": 3, "cc": 2}]), encoding="utf-8")
    q_fn = query_decompiler(action="functions", offline_input=rz_aflj_p)
    assert q_fn["ok"] is True and q_fn["backend_used"] == "rizin(offline)"
    assert q_fn["data"]["functions"][0]["name"] == "sym.main"

    rz_izj_p = tmp_path / "izj.json"
    rz_izj_p.write_text(json.dumps([{"vaddr": 0x402000, "paddr": 0x800, "section": ".rdata", "string": "CAN_BUS_OK"}]), encoding="utf-8")
    q_str = query_decompiler(action="strings_xrefs", backend="rizin", offline_input=rz_izj_p)
    assert q_str["ok"] is True and q_str["data"]["strings"][0]["value"] == "CAN_BUS_OK"

    rz_pdfj_p = tmp_path / "pdfj.json"
    rz_pdfj_p.write_text(
        json.dumps({"name": "sym.crc", "addr": 0x401100, "ops": [{"offset": 0x401100, "disasm": "xor eax, eax", "type": "xor"}]}),
        encoding="utf-8",
    )
    q_da = query_decompiler(action="disasm", offline_input=rz_pdfj_p)
    assert q_da["ok"] is True and "xor eax, eax" in q_da["data"]["disassembly"]

    od_p = tmp_path / "sample.asm"
    od_p.write_text("00001000 <entry>:\n  1000: 90  nop\n  1001: c3  ret\n", encoding="utf-8")
    q_od = query_decompiler(action="disasm", offline_input=od_p)
    assert q_od["ok"] is True and q_od["backend_used"] == "objdump(offline)"
    assert q_od["data"]["functions"][0]["name"] == "entry"

    # Guardrail validation errors
    with pytest.raises(ValueError):
        query_decompiler(action="invalid_action")
    with pytest.raises(ValueError):
        query_decompiler(action="functions", backend="unknown_tool")
    with pytest.raises(ValueError):
        generate_hook_template("nonexistent_template")

    # Protocol evidence pulled from `.agent-re/` workspace ledger into a PE dossier
    ws = tmp_path / "proto_ws"
    proto = infer_protocol(modbus_capture_path)
    EvidenceLedger(ws).record(tool="infer_protocol", target=str(modbus_capture_path), backend="builtin", data=proto)
    rep = generate_investigation_report(pe64_path, tmp_path / "pe_with_proto", workspace=ws)
    assert rep["has_protocol_visualization"] is True
    html_txt = Path(rep["html_report"]).read_text(encoding="utf-8")
    assert 'aria-label="Protocol Field Layout and CRC Diagram"' in html_txt
    assert "crc16_modbus_le" in html_txt

