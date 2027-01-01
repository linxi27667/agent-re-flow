"""Tests for honest doctor, REA base catalog/bridge, CLI subprocesses, and 27-tool MCP Server."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from agent_re_flow.doctor import run_doctor
from agent_re_flow.mcp_server import TOOLS, handle_rpc_request, schema_size_bytes
from agent_re_flow.rea_bridge import rea_status, run_rea_command, search_rea_tools


def test_doctor_and_rea_bridge_honesty() -> None:
    doc = run_doctor()
    assert doc["builtin_engine_ready"] is True
    assert doc["readiness_tier"] in (
        "full_rea_and_builtin",
        "builtin_plus_binutils_and_npx_rea",
        "builtin_plus_binutils",
        "builtin_offline_only",
    )
    st = rea_status()
    assert st["base_engine"].startswith("morluto/rea@")
    assert st["ecosystem_adapters_count"] >= 15

    cat = search_rea_tools("firmware")
    assert cat["total_families"] == 20
    assert cat["matched_count"] >= 2

    dry = run_rea_command("analyze_javascript_application", ["./app.asar"], dry_run=True)
    assert dry["dry_run"] is True
    assert dry["command"] == "analyze-javascript-application"


def test_mcp_server_27_tools_low_token_schema_and_dispatch(pe64_path: Path, tmp_path: Path) -> None:
    assert len(TOOLS) == 27
    sz = schema_size_bytes()
    # Hard token-budget assertion: < 12 KB (12,288 B) vs raw REA's 1.83 MB!
    assert sz < 12_288, f"MCP schema bloated to {sz} bytes!"

    init_resp = handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp and init_resp["result"]["serverInfo"]["name"] == "agent-re-flow"
    assert init_resp["result"]["serverInfo"]["version"] == "0.4.0"

    list_resp = handle_rpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert list_resp and len(list_resp["result"]["tools"]) == 27

    call_resp = handle_rpc_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "triage_artifact",
                "arguments": {"target": str(pe64_path), "workspace": str(tmp_path)},
            },
        }
    )
    assert call_resp and call_resp["result"]["isError"] is False
    payload = json.loads(call_resp["result"]["content"][0]["text"])
    assert payload["kind"] == "pe"
    assert payload["evidence_id"].startswith("EV-")
    assert "toolchains" in payload and "capabilities" in payload

    # Test new MCP tools: diff_artifacts & workspace_handoff
    pe_copy = tmp_path / "copy.exe"
    raw = bytearray(pe64_path.read_bytes())
    raw[0x450] ^= 0xFF
    pe_copy.write_bytes(bytes(raw))
    diff_resp = handle_rpc_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "diff_artifacts",
                "arguments": {"target_a": str(pe64_path), "target_b": str(pe_copy)},
            },
        }
    )
    assert diff_resp and diff_resp["result"]["isError"] is False
    diff_data = json.loads(diff_resp["result"]["content"][0]["text"])
    assert diff_data["identical"] is False
    assert diff_data["byte_diff_range_count"] >= 1

    ann_resp = handle_rpc_request(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "workspace_handoff",
                "arguments": {
                    "workspace": str(tmp_path),
                    "action": "annotate",
                    "target": str(pe64_path),
                    "key": "0x1000",
                    "label": "decrypt_entry",
                    "note": "AES S-Box referenced nearby",
                },
            },
        }
    )
    assert ann_resp and ann_resp["result"]["isError"] is False

    ho_resp = handle_rpc_request(
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "workspace_handoff",
                "arguments": {"workspace": str(tmp_path), "action": "export"},
            },
        }
    )
    assert ho_resp and ho_resp["result"]["isError"] is False
    ho_data = json.loads(ho_resp["result"]["content"][0]["text"])
    assert len(ho_data["annotations"]) == 1
    assert "decrypt_entry" in ho_data["handoff_markdown"]


def test_cli_end_to_end_and_stdio_mcp_roundtrip(pe64_path: Path) -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "agent_re_flow.cli", "triage", str(pe64_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert out["kind"] == "pe"

    # Real stdio MCP JSON-RPC roundtrip
    req_lines = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "rea_search_tools", "arguments": {"query": "android"}},
                }
            ),
        ]
    ) + "\n"
    mcp_proc = subprocess.run(
        [sys.executable, "-m", "agent_re_flow.cli", "mcp"],
        input=req_lines,
        capture_output=True,
        text=True,
        check=False,
    )
    assert mcp_proc.returncode == 0, mcp_proc.stderr
    resps = [json.loads(ln) for ln in mcp_proc.stdout.strip().splitlines()]
    assert len(resps) == 3
    assert len(resps[1]["result"]["tools"]) == 27
    call_data = json.loads(resps[2]["result"]["content"][0]["text"])
    assert call_data["matched_count"] >= 2
