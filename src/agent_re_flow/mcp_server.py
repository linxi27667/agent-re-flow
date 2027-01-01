"""Zero-SDK stdio JSON-RPC 2.0 MCP Server exposing 29 curated low-token RE tools.

Designed as a thin, progressive-disclosure shell (<12 KB schema vs raw REA's ~1.83 MB)
on top of morluto/rea + zero-dependency deterministic engines.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from agent_re_flow import __version__
from agent_re_flow.binary_parser import triage_artifact
from agent_re_flow.bus_cluster import cluster_bus_frames
from agent_re_flow.decompiler_bridge import (
    SUPPORTED_BACKENDS,
    SUPPORTED_DECOMPILER_ACTIONS,
    SUPPORTED_HOOK_TEMPLATES,
    generate_hook_template,
    query_decompiler,
)
from agent_re_flow.deobfuscate import deobfuscate_artifact
from agent_re_flow.diff_engine import diff_artifacts
from agent_re_flow.disasm_bridge import disassemble_binary, list_native_symbols
from agent_re_flow.doctor import run_doctor
from agent_re_flow.exposure_audit import audit_exposure
from agent_re_flow.firmware import analyze_firmware
from agent_re_flow.firmware_mmio import SUPPORTED_MCU_PROFILES, analyze_firmware_mmio
from agent_re_flow.fw_diff import diff_firmware_images
from agent_re_flow.ledger import (
    SUPPORTED_CLAIM_TYPES,
    EvidenceLedger,
    verify_claim,
    verify_rebuild_vectors,
)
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
        "description": "Honest probe of morluto/rea, Node, binutils, Ghidra, IDA, Rizin, Frida, JADX, x64dbg, binwalk, capa, diec, unblob, ksc, usb-rea, bla.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "triage_artifact",
        "description": "Zero-dep triage (PE/ELF/Mach-O/WASM/APK/ASAR/PCAPNG/JS/Firmware) with toolchain & capability detection; optional `.agent-re/` ledger write.",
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
        "description": "Extract ASCII/UTF-16LE strings with offsets, IOCs (URLs/IPs/paths/SQL/AT/MQTT/secrets), and crypto constants (AES/SHA256/CRC32/ChaCha20/TEA).",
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
        "description": "MCU/IoT firmware analyzer: HEX/SREC/UF2/raw decoding, Cortex-M vectors, ESP-IDF, RTOS hints, signatures, safe carving, MMIO & mcu-hints export.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "base_address": {"type": "string"},
                "export_mcu_hints_path": {"type": "string"},
                "carve_dir": {"type": "string"},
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
        "description": "Disassemble binary, symbol, or address range via local `objdump` or `arm-none-eabi-objdump`.",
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
        "description": "Analyze JS/TS bundles, folders, or Electron `.asar` archives for routes, IPC, headers, source maps, and obfuscation.",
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
        "description": "Safely extract an Electron `.asar` archive with path-traversal protection.",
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
        "description": "Infer binary/serial/USB/PCAPNG protocol layout, 20 CRCs (trailing/interior), LOO labeled-action fits, Python dissector & `.ksy` schema.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "scaffold_out": {"type": "string"},
                "ksy_out": {"type": "string"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "audit_exposure",
        "description": "Blue-team anti-RE exposure audit for files or release dirs: 0-100 score, honest A-F grade, coverage gaps, optional SARIF 2.1.0.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "sarif_out": {"type": "string"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "rea_status",
        "description": "Inspect morluto/rea invocation readiness (global CLI, local fork dist, npx) and companion adapters.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "rea_search_tools",
        "description": "Search morluto/rea v7.1.0's 20 official tool families without loading its 1.83 MB schema.",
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
        "description": "Run a morluto/rea CLI command with optional dry_run preview and `.agent-re/` ledger recording.",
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
        "description": "List evidence entries, claim verdicts, and knowledge graph from workspace `.agent-re/` ledger.",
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
        "description": "Record a structured observation or external tool result into `.agent-re/` ledger.",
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
        "description": "Mechanically verify an RE claim against ground truth (13 claim types); returns VERIFIED/REFUTED/UNVERIFIED.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "claim_type": {"type": "string", "enum": list(SUPPORTED_CLAIM_TYPES)},
                "expected": {"type": "string"},
                "workspace": {"type": "string"},
            },
            "required": ["target", "claim_type", "expected"],
        },
    },
    {
        "name": "verify_rebuild",
        "description": "Differential rebuild oracle: test a reconstructed Python func against golden I/O vectors with optional inverse round-trip check.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "module_path": {"type": "string"},
                "func_name": {"type": "string"},
                "vectors_path": {"type": "string"},
                "roundtrip_func": {"type": "string"},
            },
            "required": ["module_path", "func_name", "vectors_path"],
        },
    },
    {
        "name": "generate_report",
        "description": "Generate zero-CDN HTML+SVG, Markdown, JSON evidence bundle, and optional IDA-NO-MCP-style AI workspace pack.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "out_dir": {"type": "string"},
                "workspace": {"type": "string"},
                "ai_pack": {"type": "boolean", "default": False},
            },
            "required": ["target", "out_dir"],
        },
    },
    {
        "name": "pe_string_xrefs",
        "description": "Find ASCII/UTF-16LE string VAs in PE32/PE32+ and locate x86 PUSH/MOV or x64 RIP-relative LEA xrefs + nearby CALLs.",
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
        "description": "Parse Win32 .rsrc RT_MENU (WM_COMMAND IDs), RT_DIALOG controls, and RT_STRING entries with zero deps.",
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
        "description": "Fingerprint unknown container blobs: magic bytes, Shannon entropy, block alignment, text encoding hints.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "block_size": {"type": "integer", "default": 16},
            },
            "required": ["target"],
        },
    },
    {
        "name": "diff_artifacts",
        "description": "Byte-range + structural diff between two artifacts (scalars, sections, imports/exports, strings, capabilities, exposure delta).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_a": {"type": "string"},
                "target_b": {"type": "string"},
                "max_byte_ranges": {"type": "integer", "default": 40},
            },
            "required": ["target_a", "target_b"],
        },
    },
    {
        "name": "workspace_handoff",
        "description": "Context-compaction knowledge graph tool: export handoff snapshot, annotate symbol/offset, or add explicit unknown.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "default": "."},
                "action": {"type": "string", "enum": ["export", "annotate", "add_unknown"], "default": "export"},
                "target": {"type": "string"},
                "key": {"type": "string"},
                "label": {"type": "string"},
                "note": {"type": "string", "default": ""},
                "out_md": {"type": "string"},
            },
        },
    },
    {
        "name": "decompile_query",
        "description": "Token-budgeted read-only decompiler/disasm bridge (Ghidra/Rizin/objdump + offline JSON/text fixtures).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "action": {"type": "string", "enum": list(SUPPORTED_DECOMPILER_ACTIONS), "default": "status"},
                "backend": {"type": "string", "enum": list(SUPPORTED_BACKENDS), "default": "auto"},
                "symbol": {"type": "string"},
                "address": {"type": "string"},
                "max_items": {"type": "integer", "default": 80},
                "max_lines": {"type": "integer", "default": 120},
                "offline_input": {"type": "string"},
            },
        },
    },
    {
        "name": "generate_hook_template",
        "description": "Generate strictly read-only authorized Frida diagnostic/protocol-logging hook template.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "template_kind": {"type": "string", "enum": list(SUPPORTED_HOOK_TEMPLATES), "default": "native_trace"},
                "module_name": {"type": "string"},
                "target_symbol": {"type": "string"},
                "offset": {"type": "string"},
                "arg_count": {"type": "integer", "default": 4},
                "max_bytes": {"type": "integer", "default": 128},
                "out_path": {"type": "string"},
            },
        },
    },
    {
        "name": "firmware_mmio",
        "description": "Cross-reference Cortex-M/ESP32 MMIO peripherals, registers & bitfields (built-in maps + CMSIS-SVD XML); export mcu-hints.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "mcu": {"type": "string", "enum": list(SUPPORTED_MCU_PROFILES), "default": "auto"},
                "svd_path": {"type": "string"},
                "base_address": {"type": "string"},
                "export_mcu_hints_path": {"type": "string"},
                "workspace": {"type": "string"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "deobfuscate_artifact",
        "description": "Unmask single/rolling XOR, x86/Thumb stack strings, Base64/Hex/Zlib/Gzip payloads & extended crypto/CRC tables.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "cribs": {"type": "array", "items": {"type": "string"}},
                "xor_key_hex": {"type": "string"},
                "max_hits": {"type": "integer", "default": 60},
                "extract_dir": {"type": "string"},
                "workspace": {"type": "string"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "fw_diff",
        "description": "Dual-version firmware diff (.bin/.hex/.srec/.uf2/.elf): block heatmap, entropy shifts, strings/constants, vectors & HTML+SVG.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "firmware_a": {"type": "string"},
                "firmware_b": {"type": "string"},
                "block_size": {"type": "integer"},
                "out_html": {"type": "string"},
            },
            "required": ["firmware_a", "firmware_b"],
        },
    },
    {
        "name": "bus_cluster",
        "description": "Cluster serial/Modbus/binary/CAN bus frames by header, length & CRC tail; classify const/counter/payload & emit parsers.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "min_cluster_size": {"type": "integer", "default": 1},
                "out_html": {"type": "string"},
                "out_ksy_dir": {"type": "string"},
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
            carve_dir=args.get("carve_dir"),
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
        return infer_protocol(
            args["target"],
            scaffold_out=args.get("scaffold_out"),
            ksy_out=args.get("ksy_out"),
        )

    if name == "audit_exposure":
        return audit_exposure(args["target"], sarif_out=args.get("sarif_out"))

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
        return verify_rebuild_vectors(
            args["module_path"],
            args["func_name"],
            args["vectors_path"],
            roundtrip_func=args.get("roundtrip_func"),
        )

    if name == "generate_report":
        return generate_investigation_report(
            args["target"],
            args["out_dir"],
            workspace=args.get("workspace"),
            ai_pack=bool(args.get("ai_pack", False)),
        )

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

    if name == "diff_artifacts":
        return diff_artifacts(
            args["target_a"],
            args["target_b"],
            max_byte_ranges=int(args.get("max_byte_ranges", 40)),
        )

    if name == "workspace_handoff":
        ledger = EvidenceLedger(args.get("workspace", "."))
        action = str(args.get("action", "export")).lower()
        if action == "annotate":
            return ledger.annotate(
                str(args.get("target", "")),
                str(args.get("key", "")),
                str(args.get("label", "")),
                note=str(args.get("note", "")),
            )
        if action == "add_unknown":
            return ledger.add_unknown(
                str(args.get("key", args.get("label", "unknown"))),
                str(args.get("note", "")),
                next_action=str(args.get("target", "")),
            )
        return ledger.export_handoff(out_md=args.get("out_md"))

    if name == "decompile_query":
        return query_decompiler(
            args.get("target"),
            action=str(args.get("action", "status")),
            backend=str(args.get("backend", "auto")),
            symbol=args.get("symbol"),
            address=args.get("address"),
            max_items=int(args.get("max_items", 80)),
            max_lines=int(args.get("max_lines", 120)),
            offline_input=args.get("offline_input"),
        )

    if name == "generate_hook_template":
        return generate_hook_template(
            str(args.get("template_kind", "native_trace")),
            module_name=args.get("module_name"),
            target_symbol=args.get("target_symbol"),
            offset=args.get("offset"),
            arg_count=int(args.get("arg_count", 4)),
            max_bytes=int(args.get("max_bytes", 128)),
            out_path=args.get("out_path"),
        )

    if name == "firmware_mmio":
        base_raw = args.get("base_address")
        base_int = int(base_raw, 0) if isinstance(base_raw, str) and base_raw.strip() else None
        res = analyze_firmware_mmio(
            args["target"],
            mcu=str(args.get("mcu", "auto")),
            svd_path=args.get("svd_path"),
            base_address=base_int,
            export_mcu_hints_path=args.get("export_mcu_hints_path"),
        )
        if args.get("workspace"):
            ev = EvidenceLedger(args["workspace"]).record(
                tool="firmware_mmio",
                target=res["target"],
                backend=f"builtin_mmio({res['mcu_profile']})",
                data=res,
            )
            res["evidence_id"] = ev["evidence_id"]
        return res

    if name == "deobfuscate_artifact":
        res = deobfuscate_artifact(
            args["target"],
            cribs=list(args["cribs"]) if args.get("cribs") else None,
            xor_key_hex=args.get("xor_key_hex"),
            max_hits=int(args.get("max_hits", 60)),
            extract_dir=args.get("extract_dir"),
        )
        if args.get("workspace"):
            ev = EvidenceLedger(args["workspace"]).record(
                tool="deobfuscate_artifact",
                target=res["target"],
                backend="builtin_deobfuscate",
                data=res,
            )
            res["evidence_id"] = ev["evidence_id"]
        return res

    if name == "fw_diff":
        return diff_firmware_images(
            args["firmware_a"],
            args["firmware_b"],
            block_size=int(args["block_size"]) if args.get("block_size") else None,
            out_html=args.get("out_html"),
        )

    if name == "bus_cluster":
        return cluster_bus_frames(
            args["target"],
            min_cluster_size=int(args.get("min_cluster_size", 1)),
            out_html=args.get("out_html"),
            out_ksy_dir=args.get("out_ksy_dir"),
        )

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
