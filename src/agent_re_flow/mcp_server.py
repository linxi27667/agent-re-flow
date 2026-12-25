"""Zero-SDK stdio JSON-RPC 2.0 MCP Server exposing 21 curated low-token RE tools.

Designed as a thin, progressive-disclosure shell (~11 KB schema vs raw REA's ~1.83 MB)
on top of morluto/rea + zero-dependency deterministic engines.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from agent_re_flow import __version__
from agent_re_flow.binary_parser import triage_artifact
from agent_re_flow.disasm_bridge import disassemble_binary, list_native_symbols
from agent_re_flow.doctor import run_doctor
from agent_re_flow.exposure_audit import audit_exposure
from agent_re_flow.firmware import analyze_firmware
from agent_re_flow.ledger import EvidenceLedger, verify_claim, verify_rebuild_vectors
from agent_re_flow.pe_desktop import (
    extract_pe_resources,
    find_pe_string_xrefs,
    inspect_container_blob,
)
from agent_re_flow.protocol import infer_protocol
from agent_re_flow.rea_bridge import rea_status, run_rea_command, search_rea_tools
from agent_re_flow.report import generate_investigation_report
from agent_re_flow.strings_crypto import extract_strings_and_iocs
from agent_re_flow.web_electron import analyze_web_or_electron, extract_asar_archive

TOOLS: list[dict[str, Any]] = [
    {
        "name": "doctor",
        "description": "Honest local environment diagnostic checking morluto/rea (CLI, local fork, npx), Node.js, binutils (objdump/readelf/nm/strings/arm-none-eabi), Ghidra, IDA, Rizin/r2, Frida, JADX, APKTool, x64dbg, binwalk, tshark, usb-rea, and bla.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "triage_artifact",
        "description": "Zero-dependency deterministic triage for PE/PE32+, ELF32/64, Mach-O, Android APK, JAR/ZIP, Electron ASAR, PCAP, JavaScript, or raw firmware. Optionally records evidence into workspace `.agent-re/` ledger.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "workspace": {"type": "string"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "extract_strings",
        "description": "Extract ASCII & UTF-16LE strings with exact file offsets, categorized IOCs (URLs, WebSockets, IPs, paths, registry, SQL, AT commands, MQTT topics, secrets), and cryptographic constants (AES S-box, SHA-256, MD5, CRC32, ChaCha20, TEA).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "min_length": {"type": "integer", "default": 5},
                "max_strings": {"type": "integer", "default": 200},
                "include_crypto": {"type": "boolean", "default": True},
                "pattern": {"type": "string"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "analyze_firmware",
        "description": "Embedded MCU & IoT firmware analyzer: Intel HEX/UF2/raw .bin decoding, ARM Cortex-M vector table detection, ESP-IDF header & partition table parsing, binwalk-style signature scan, entropy profile, MMIO peripheral hints, and agent-mcu-flow export.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "base_address": {"type": "string"},
                "export_mcu_hints_path": {"type": "string"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "list_symbols",
        "description": "List native symbols from ELF/PE/object binaries via local `nm` or `objdump`.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "max_symbols": {"type": "integer", "default": 200},
                "filter_text": {"type": "string"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "disassemble_binary",
        "description": "Disassemble a native binary, symbol, or address window using local `objdump` or `arm-none-eabi-objdump`.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "symbol": {"type": "string"},
                "start_address": {"type": "string"},
                "stop_address": {"type": "string"},
                "arch": {"type": "string"},
                "max_lines": {"type": "integer", "default": 160},
            },
            "required": ["target"],
        },
    },
    {
        "name": "analyze_web_electron",
        "description": "Analyze JavaScript/TypeScript bundles, directories, or Electron `.asar` archives for API routes, WebSockets, auth headers, IPC channels, source maps, and obfuscation signals.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "extract_dir": {"type": "string"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "extract_asar",
        "description": "Safely extract files from an Electron `.asar` archive into an output directory with path-traversal protection.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "asar_path": {"type": "string"},
                "out_dir": {"type": "string"},
                "max_files": {"type": "integer", "default": 500},
            },
            "required": ["asar_path", "out_dir"],
        },
    },
    {
        "name": "infer_protocol",
        "description": "Infer binary wire/serial/USB/Modbus protocol layout (preamble, constant/counter/length/payload roles, trailing CRC16/CRC8/SUM8/XOR8/CRC32 LE/BE) from hex/JSONL/PCAP frames and optionally scaffold a runnable Python dissector.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "scaffold_out": {"type": "string"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "audit_exposure",
        "description": "Blue-team anti-RE exposure audit (inspired by bla): computes 0-100 exposure score, A-F hardening grade, and concrete remediations for PE, ELF, APK, ASAR, JS, or firmware.",
        "inputSchema": {
            "type": "object",
            "properties": {"target": {"type": "string"}},
            "required": ["target"],
        },
    },
    {
        "name": "rea_status",
        "description": "Inspect the morluto/rea base engine invocation readiness (global CLI, local fork dist, or npx) and companion RE ecosystem adapters.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "rea_search_tools",
        "description": "Search morluto/rea v7.1.0's 20 official tool families and CLI commands on demand without loading its 1.83 MB MCP schema.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "default": ""},
                "domain": {"type": "string"},
            },
        },
    },
    {
        "name": "rea_run",
        "description": "Invoke any morluto/rea CLI command (e.g. analyze, inspect, decompile, analyze-javascript-application, extract-firmware) with optional dry_run preview and automatic Evidence Ledger capture.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "args": {"type": "array", "items": {"type": "string"}},
                "json_output": {"type": "boolean", "default": True},
                "dry_run": {"type": "boolean", "default": False},
                "timeout_sec": {"type": "number", "default": 120.0},
                "workspace": {"type": "string"},
            },
            "required": ["command"],
        },
    },
    {
        "name": "evidence_list",
        "description": "List recorded evidence entries and claim verification verdicts from the workspace `.agent-re/` ledger.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "default": "."},
                "limit": {"type": "integer", "default": 50},
            },
        },
    },
    {
        "name": "evidence_record",
        "description": "Record a structured observation or external tool result into the persistent `.agent-re/` Evidence Ledger.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "default": "."},
                "tool": {"type": "string"},
                "target": {"type": "string"},
                "backend": {"type": "string", "default": "analyst"},
                "notes": {"type": "string", "default": ""},
                "data": {"type": "object"},
            },
            "required": ["tool", "target", "data"],
        },
    },
    {
        "name": "verify_claim",
        "description": "Mechanically verify an RE claim against deterministic ground truth (`format_is`, `has_string`, `has_import`, `has_crypto`, `cortex_m_reset`, `protocol_checksum`), returning VERIFIED, REFUTED, or UNVERIFIED.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "claim_type": {
                    "type": "string",
                    "enum": [
                        "format_is",
                        "has_string",
                        "has_import",
                        "has_crypto",
                        "cortex_m_reset",
                        "protocol_checksum",
                    ],
                },
                "expected": {"type": "string"},
                "workspace": {"type": "string"},
            },
            "required": ["target", "claim_type", "expected"],
        },
    },
    {
        "name": "verify_rebuild",
        "description": "Differential rebuild oracle: execute a reconstructed Python function against a JSON file of golden I/O vectors to verify byte-exact behavioral parity.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "module_path": {"type": "string"},
                "func_name": {"type": "string"},
                "vectors_path": {"type": "string"},
            },
            "required": ["module_path", "func_name", "vectors_path"],
        },
    },
    {
        "name": "generate_report",
        "description": "Generate a zero-CDN offline HTML (+ inline SVG entropy map), Markdown report, and JSON evidence bundle for a target artifact.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "out_dir": {"type": "string"},
            },
            "required": ["target", "out_dir"],
        },
    },
    {
        "name": "pe_string_xrefs",
        "description": "Find ASCII/UTF-16LE string VAs in PE32/PE32+ binaries and locate x86 PUSH/MOV or x64 RIP-relative LEA code xrefs + nearby CALLs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "needle": {"type": "string"},
                "encoding": {"type": "string", "default": "ascii"},
                "max_hits": {"type": "integer", "default": 30},
            },
            "required": ["target", "needle"],
        },
    },
    {
        "name": "extract_pe_resources",
        "description": "Parse Win32 .rsrc RT_MENU (WM_COMMAND IDs), RT_DIALOG controls, and RT_STRING entries with zero external dependencies.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "max_items": {"type": "integer", "default": 200},
            },
            "required": ["target"],
        },
    },
    {
        "name": "inspect_container",
        "description": "Fingerprint unknown project/binary containers: magic bytes, Shannon entropy, block-size alignment, text encoding hints.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "block_size": {"type": "integer", "default": 16},
            },
            "required": ["target"],
        },
    },
]


def dispatch_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a single MCP tool call to the underlying deterministic module."""
    if name == "doctor":
        return run_doctor()

    if name == "triage_artifact":
        res = triage_artifact(args["target"])
        if args.get("workspace"):
            ev = EvidenceLedger(args["workspace"]).record(
                tool="triage_artifact",
                target=res["target"],
                backend=res["backend_used"],
                data=res,
            )
            res["evidence_id"] = ev["evidence_id"]
        return res

    if name == "extract_strings":
        return extract_strings_and_iocs(
            args["target"],
            min_length=int(args.get("min_length", 5)),
            max_strings=int(args.get("max_strings", 200)),
            include_crypto=bool(args.get("include_crypto", True)),
            pattern=args.get("pattern"),
        )

    if name == "analyze_firmware":
        base_raw = args.get("base_address")
        base_int = int(base_raw, 0) if isinstance(base_raw, str) and base_raw.strip() else None
        return analyze_firmware(
            args["target"],
            base_address=base_int,
            export_mcu_hints_path=args.get("export_mcu_hints_path"),
        )

    if name == "list_symbols":
        return list_native_symbols(
            args["target"],
            max_symbols=int(args.get("max_symbols", 200)),
            filter_text=args.get("filter_text"),
        )

    if name == "disassemble_binary":
        return disassemble_binary(
            args["target"],
            symbol=args.get("symbol"),
            start_address=args.get("start_address"),
            stop_address=args.get("stop_address"),
            arch=args.get("arch"),
            max_lines=int(args.get("max_lines", 160)),
        )

    if name == "analyze_web_electron":
        return analyze_web_or_electron(args["target"], extract_dir=args.get("extract_dir"))

    if name == "extract_asar":
        return extract_asar_archive(
            args["asar_path"],
            args["out_dir"],
            max_files=int(args.get("max_files", 500)),
        )

    if name == "infer_protocol":
        return infer_protocol(args["target"], scaffold_out=args.get("scaffold_out"))

    if name == "audit_exposure":
        return audit_exposure(args["target"])

    if name == "rea_status":
        return rea_status()

    if name == "rea_search_tools":
        return search_rea_tools(query=str(args.get("query", "")), domain=args.get("domain"))

    if name == "rea_run":
        res = run_rea_command(
            args["command"],
            args=list(args.get("args") or []),
            json_output=bool(args.get("json_output", True)),
            dry_run=bool(args.get("dry_run", False)),
            timeout_sec=float(args.get("timeout_sec", 120.0)),
        )
        if args.get("workspace") and not res.get("dry_run"):
            ev = EvidenceLedger(args["workspace"]).record(
                tool=f"rea:{args['command']}",
                target=" ".join(args.get("args") or []),
                backend=f"morluto/rea({res.get('rea_mode', 'unknown')})",
                data=res,
            )
            res["evidence_id"] = ev["evidence_id"]
        return res

    if name == "evidence_list":
        return EvidenceLedger(args.get("workspace", ".")).list_entries(limit=int(args.get("limit", 50)))

    if name == "evidence_record":
        return EvidenceLedger(args.get("workspace", ".")).record(
            tool=str(args["tool"]),
            target=str(args["target"]),
            backend=str(args.get("backend", "analyst")),
            notes=str(args.get("notes", "")),
            data=dict(args["data"]),
        )

    if name == "verify_claim":
        return verify_claim(
            args["target"],
            args["claim_type"],
            args["expected"],
            workspace=args.get("workspace"),
        )

    if name == "verify_rebuild":
        return verify_rebuild_vectors(args["module_path"], args["func_name"], args["vectors_path"])

    if name == "generate_report":
        return generate_investigation_report(args["target"], args["out_dir"])

    if name == "pe_string_xrefs":
        return find_pe_string_xrefs(
            args["target"],
            args["needle"],
            encoding=str(args.get("encoding", "ascii")),
            max_hits=int(args.get("max_hits", 30)),
        )

    if name == "extract_pe_resources":
        return extract_pe_resources(args["target"], max_items=int(args.get("max_items", 200)))

    if name == "inspect_container":
        return inspect_container_blob(args["target"], block_size=int(args.get("block_size", 16)))

    raise KeyError(f"Unknown MCP tool: {name}")


def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 MCP message and return response dict (or None for notifications)."""
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "agent-re-flow", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        tname = params.get("name", "")
        targs = params.get("arguments") or {}
        try:
            payload = dispatch_tool(tname, targs)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc), "tool": tname}, ensure_ascii=False)}],
                    "isError": True,
                },
            }

    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> int:
    """Run line-delimited JSON-RPC 2.0 MCP server on stdin/stdout."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
            sys.stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


def schema_size_bytes() -> int:
    """Measure serialized JSON byte size of tools/list schema (for token-budget assertions)."""
    return len(json.dumps({"tools": TOOLS}, ensure_ascii=False).encode("utf-8"))
