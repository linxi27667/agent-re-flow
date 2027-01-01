"""CLI entry point for agent-re-flow (`agent-re`, `agent-re-flow`, `re-flow`)."""

from __future__ import annotations

import argparse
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
from agent_re_flow.mcp_server import TOOLS, schema_size_bytes, serve_stdio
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


def _emit(data: Any, as_json: bool = True) -> None:
    if as_json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    else:
        print(json.dumps(data, indent=2, ensure_ascii=False))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agent-re",
        description="AI-Native Reverse Engineering CLI & MCP platform built on morluto/rea.",
    )
    p.add_argument("--version", action="version", version=f"agent-re-flow {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    # doctor
    sub.add_parser("doctor", help="Probe REA base, binutils, and external RE engines honestly.")

    # triage
    t = sub.add_parser("triage", help="Deterministic static triage for PE/ELF/Mach-O/WASM/APK/ASAR/PCAPNG/JS/Firmware.")
    t.add_argument("target")
    t.add_argument("--workspace", help="Record evidence entry in <workspace>/.agent-re/")

    # strings
    s = sub.add_parser("strings", help="Extract ASCII/UTF-16LE strings, IOCs, and crypto constants.")
    s.add_argument("target")
    s.add_argument("--min-len", type=int, default=5)
    s.add_argument("--max", type=int, default=200)
    s.add_argument("--no-crypto", action="store_true")
    s.add_argument("--pattern", help="Regex filter on extracted strings")

    # firmware
    fw = sub.add_parser("firmware", help="MCU/IoT firmware analysis (Cortex-M, ESP-IDF, HEX/SREC/UF2, RTOS, carving).")
    fw.add_argument("target")
    fw.add_argument("--base", help="Override flash base address (e.g. 0x08000000)")
    fw.add_argument("--mcu", default="auto", choices=list(SUPPORTED_MCU_PROFILES), help="MCU profile for MMIO cross-ref")
    fw.add_argument("--svd", dest="svd_path", help="Optional CMSIS-SVD XML file for exact peripheral/register resolution")
    fw.add_argument("--export-mcu-hints", help="Write re_hardware_hints.json for agent-mcu-flow")
    fw.add_argument("--carve-dir", help="Safely carve supported compressed/PEM payloads into directory")

    # firmware-mmio
    fm = sub.add_parser(
        "firmware-mmio",
        help="Cross-reference stripped ARM Cortex-M / ESP32 MMIO peripherals & registers (built-in maps + CMSIS-SVD).",
    )
    fm.add_argument("target")
    fm.add_argument("--mcu", default="auto", choices=list(SUPPORTED_MCU_PROFILES))
    fm.add_argument("--svd", dest="svd_path", help="Optional CMSIS-SVD XML file (zero-dep ElementTree parser)")
    fm.add_argument("--base", help="Override flash base address (e.g. 0x08000000)")
    fm.add_argument("--export-mcu-hints", help="Write enriched re_hardware_hints.json for agent-mcu-flow")
    fm.add_argument("--workspace", help="Record MMIO cross-reference evidence in <workspace>/.agent-re/")

    # deobfuscate
    db = sub.add_parser(
        "deobfuscate",
        help="Zero-dep XOR (single/rolling), stack-string, Base64/Hex/Zlib/Gzip & crypto-artifact scanner.",
    )
    db.add_argument("target")
    db.add_argument("--crib", action="append", dest="cribs", help="Custom known-plaintext XOR crib (repeatable)")
    db.add_argument("--xor-key", dest="xor_key_hex", help="Optional explicit hex XOR key for direct sweep")
    db.add_argument("--max-hits", type=int, default=60)
    db.add_argument("--extract-dir", help="Optional output dir for unmasked Base64/Hex/Zlib/Gzip payloads")
    db.add_argument("--workspace", help="Record deobfuscation evidence in <workspace>/.agent-re/")

    # symbols
    sym = sub.add_parser("symbols", help="List native symbols via local nm/objdump.")
    sym.add_argument("target")
    sym.add_argument("--max", type=int, default=200)
    sym.add_argument("--filter", dest="filter_text")

    # disasm
    da = sub.add_parser("disasm", help="Disassemble binary or symbol via local objdump.")
    da.add_argument("target")
    da.add_argument("--symbol")
    da.add_argument("--start")
    da.add_argument("--stop")
    da.add_argument("--arch")
    da.add_argument("--max-lines", type=int, default=160)

    # decompile
    dc = sub.add_parser(
        "decompile",
        help="Unified token-budgeted read-only decompiler/disasm bridge (Ghidra/Rizin/objdump + offline fixtures).",
    )
    dc.add_argument("target", nargs="?", help="Target binary path (optional when --action status or --offline-input)")
    dc.add_argument("--action", default="status", choices=list(SUPPORTED_DECOMPILER_ACTIONS))
    dc.add_argument("--backend", default="auto", choices=list(SUPPORTED_BACKENDS))
    dc.add_argument("--symbol", help="Symbol or filter substring")
    dc.add_argument("--address", help="Optional seek address (e.g. 0x1000)")
    dc.add_argument("--max-items", type=int, default=80)
    dc.add_argument("--max-lines", type=int, default=120)
    dc.add_argument("--offline-input", help="Pre-captured Rizin JSON, Ghidra JSON, or objdump text fixture")
    dc.add_argument("--timeout", type=float, default=45.0)

    # hook-template
    hk = sub.add_parser(
        "hook-template",
        help="Generate strictly read-only authorized Frida diagnostic/protocol-logging hook template.",
    )
    hk.add_argument("template_kind", choices=list(SUPPORTED_HOOK_TEMPLATES))
    hk.add_argument("--module", dest="module_name", help="Target module or class name")
    hk.add_argument("--symbol", dest="target_symbol", help="Target exported function or method name")
    hk.add_argument("--offset", help="Optional hex offset inside module (for native_trace)")
    hk.add_argument("--arg-count", type=int, default=4)
    hk.add_argument("--max-bytes", type=int, default=128)
    hk.add_argument("--max-items", type=int, default=100)
    hk.add_argument("--out", dest="out_path", help="Optional output file path for generated .js script")

    # web
    wb = sub.add_parser("web", help="Analyze JS bundle, directory, or Electron .asar archive.")
    wb.add_argument("target")
    wb.add_argument("--extract-dir", help="Extract Electron .asar files to this directory")

    # extract-asar
    ex = sub.add_parser("extract-asar", help="Safely extract an Electron .asar archive.")
    ex.add_argument("asar_path")
    ex.add_argument("out_dir")

    # protocol
    pr = sub.add_parser("protocol", help="Infer binary/serial/USB protocol fields & CRC from frames.")
    pr.add_argument("target")
    pr.add_argument("--scaffold-out", help="Write standalone Python protocol dissector")
    pr.add_argument("--ksy-out", help="Write Kaitai Struct (.ksy) YAML definition")

    # exposure
    exp = sub.add_parser("exposure", help="Blue-team anti-RE exposure audit (0-100 score & A-F grade).")
    exp.add_argument("target")
    exp.add_argument("--sarif-out", help="Export findings as SARIF 2.1.0 JSON")
    exp.add_argument("--max-exposure", type=int, help="Fail with exit code 2 if exposure_score exceeds threshold")

    # pe-xref
    px = sub.add_parser("pe-xref", help="Zero-dep PE32/PE32+ string VA & code xref scanner.")
    px.add_argument("target")
    px.add_argument("needle")
    px.add_argument("--encoding", default="ascii", choices=["ascii", "utf-16le"])
    px.add_argument("--max", type=int, default=30)

    # pe-rsrc
    prsrc = sub.add_parser("pe-rsrc", help="Zero-dep Win32 .rsrc parser (RT_MENU, RT_DIALOG, RT_STRING).")
    prsrc.add_argument("target")
    prsrc.add_argument("--max", type=int, default=200)

    # container
    cnt = sub.add_parser("container", help="Fingerprint unknown container blob (magic, entropy, alignment).")
    cnt.add_argument("target")
    cnt.add_argument("--block-size", type=int, default=16)

    # diff
    df = sub.add_parser("diff", help="Byte-level and structural diff between two artifacts.")
    df.add_argument("target_a")
    df.add_argument("target_b")
    df.add_argument("--max-ranges", type=int, default=40)

    # fw-diff
    fwd = sub.add_parser(
        "fw-diff",
        help="Structured dual-version firmware diff (.bin/.hex/.srec/.uf2/.elf): block heatmap, entropy shifts, strings/constants, vector table & HTML+SVG archive.",
    )
    fwd.add_argument("firmware_a", help="Baseline firmware image (.bin/.hex/.srec/.uf2/.elf)")
    fwd.add_argument("firmware_b", help="Updated firmware image (.bin/.hex/.srec/.uf2/.elf)")
    fwd.add_argument("--block-size", type=int, help="Optional explicit chunk size in bytes")
    fwd.add_argument("--max-blocks", type=int, default=128)
    fwd.add_argument("--entropy-threshold", type=float, default=0.75)
    fwd.add_argument("--base", help="Optional flash base address override (e.g. 0x08000000)")
    fwd.add_argument("--out-html", help="Write zero-CDN single-file offline HTML+SVG firmware diff archive")
    fwd.add_argument("--workspace", help="Record firmware diff evidence into <workspace>/.agent-re/")

    # bus-cluster
    bc = sub.add_parser(
        "bus-cluster",
        help="Cluster serial/Modbus/custom binary/CAN bus frames by header, length & CRC tail and infer candidate parsers.",
    )
    bc.add_argument("target", help="Bus capture file (hex dump, candump, JSON/JSONL, PCAP/PCAPNG)")
    bc.add_argument("--min-cluster-size", type=int, default=1)
    bc.add_argument("--out-html", help="Write zero-CDN offline HTML+SVG bus cluster dossier")
    bc.add_argument("--out-ksy-dir", help="Write per-cluster candidate Kaitai Struct (.ksy) files to directory")
    bc.add_argument("--workspace", help="Record bus clustering evidence into <workspace>/.agent-re/")

    # annotate
    ann = sub.add_parser("annotate", help="Record a symbol/offset annotation in workspace ledger.")
    ann.add_argument("target")
    ann.add_argument("key")
    ann.add_argument("label")
    ann.add_argument("--workspace", default=".")
    ann.add_argument("--note", default="")
    ann.add_argument("--kind", default="symbol")

    # handoff
    ho = sub.add_parser("handoff", help="Export compact context-compaction rollover snapshot.")
    ho.add_argument("--workspace", default=".")
    ho.add_argument("--out-md", help="Write handoff snapshot Markdown to file")

    # rea
    rea_p = sub.add_parser("rea", help="Interact with the morluto/rea base engine & searchable catalog.")
    rea_sub = rea_p.add_subparsers(dest="rea_cmd", required=True)
    rea_sub.add_parser("status", help="Show REA invocation mode and companion ecosystem adapters.")
    rcat = rea_sub.add_parser("search", help="Search REA's 20 tool families & commands.")
    rcat.add_argument("query", nargs="?", default="")
    rcat.add_argument("--domain")
    rrun = rea_sub.add_parser("run", help="Run any morluto/rea CLI command with optional Evidence capture.")
    rrun.add_argument("command")
    rrun.add_argument("rea_args", nargs=argparse.REMAINDER)
    rrun.add_argument("--dry-run", action="store_true")
    rrun.add_argument("--no-json", action="store_true")
    rrun.add_argument("--timeout", type=float, default=120.0)
    rrun.add_argument("--workspace")

    # evidence
    ev = sub.add_parser("evidence", help="Inspect workspace .agent-re/ Evidence Ledger.")
    ev.add_argument("--workspace", default=".")
    ev.add_argument("--limit", type=int, default=50)

    # verify
    vf = sub.add_parser("verify", help="Mechanically verify an RE claim against ground truth.")
    vf.add_argument("target")
    vf.add_argument("claim_type", choices=list(SUPPORTED_CLAIM_TYPES))
    vf.add_argument("expected")
    vf.add_argument("--workspace")

    # rebuild-check
    rb = sub.add_parser("rebuild-check", help="Differential oracle: test reconstructed Python func vs golden I/O vectors.")
    rb.add_argument("module_path")
    rb.add_argument("func_name")
    rb.add_argument("vectors_path")
    rb.add_argument("--roundtrip-func", help="Optional inverse function name to verify inv_fn(fn(x)) == x")
    rb.add_argument("--oracle-cmd", nargs="+", help="Optional live oracle command argv (no shell)")

    # report
    rp = sub.add_parser("report", help="Generate zero-CDN HTML+SVG, Markdown, JSON report & optional AI workspace pack.")
    rp.add_argument("target")
    rp.add_argument("--out-dir", required=True)
    rp.add_argument("--workspace", help="Include verified facts/unknowns from <workspace>/.agent-re/")
    rp.add_argument("--ai-pack", action="store_true", help="Emit grep-friendly IDA-NO-MCP-style AI workspace folder")

    # mcp
    mc = sub.add_parser("mcp", help=f"Start zero-SDK stdio JSON-RPC 2.0 MCP Server ({len(TOOLS)} curated tools).")
    mc.add_argument("--schema-stats", action="store_true", help="Print MCP schema size stats and exit.")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    ns = parser.parse_args(argv)

    if ns.cmd == "doctor":
        _emit(run_doctor())
        return 0

    if ns.cmd == "triage":
        res = triage_artifact(ns.target)
        if ns.workspace:
            ev = EvidenceLedger(ns.workspace).record(
                tool="triage",
                target=res["target"],
                backend=res["backend_used"],
                data=res,
            )
            res["evidence_id"] = ev["evidence_id"]
        _emit(res)
        return 0

    if ns.cmd == "strings":
        _emit(
            extract_strings_and_iocs(
                ns.target,
                min_length=ns.min_len,
                max_strings=ns.max,
                include_crypto=not ns.no_crypto,
                pattern=ns.pattern,
            )
        )
        return 0

    if ns.cmd == "firmware":
        base_int = int(ns.base, 0) if ns.base else None
        _emit(
            analyze_firmware(
                ns.target,
                base_address=base_int,
                export_mcu_hints_path=ns.export_mcu_hints,
                carve_dir=ns.carve_dir,
                mcu=ns.mcu,
                svd_path=ns.svd_path,
            )
        )
        return 0

    if ns.cmd == "firmware-mmio":
        base_int = int(ns.base, 0) if ns.base else None
        res = analyze_firmware_mmio(
            ns.target,
            mcu=ns.mcu,
            svd_path=ns.svd_path,
            base_address=base_int,
            export_mcu_hints_path=ns.export_mcu_hints,
        )
        if ns.workspace:
            ev = EvidenceLedger(ns.workspace).record(
                tool="firmware-mmio",
                target=res["target"],
                backend=f"builtin_mmio({res['mcu_profile']})",
                data=res,
            )
            res["evidence_id"] = ev["evidence_id"]
        _emit(res)
        return 0

    if ns.cmd == "deobfuscate":
        res = deobfuscate_artifact(
            ns.target,
            cribs=ns.cribs,
            xor_key_hex=ns.xor_key_hex,
            max_hits=ns.max_hits,
            extract_dir=ns.extract_dir,
        )
        if ns.workspace:
            ev = EvidenceLedger(ns.workspace).record(
                tool="deobfuscate",
                target=res["target"],
                backend="builtin_deobfuscate",
                data=res,
            )
            res["evidence_id"] = ev["evidence_id"]
        _emit(res)
        return 0

    if ns.cmd == "symbols":
        _emit(list_native_symbols(ns.target, max_symbols=ns.max, filter_text=ns.filter_text))
        return 0

    if ns.cmd == "disasm":
        _emit(
            disassemble_binary(
                ns.target,
                symbol=ns.symbol,
                start_address=ns.start,
                stop_address=ns.stop,
                arch=ns.arch,
                max_lines=ns.max_lines,
            )
        )
        return 0

    if ns.cmd == "decompile":
        res = query_decompiler(
            ns.target,
            action=ns.action,
            backend=ns.backend,
            symbol=ns.symbol,
            address=ns.address,
            max_items=ns.max_items,
            max_lines=ns.max_lines,
            offline_input=ns.offline_input,
            timeout_sec=ns.timeout,
        )
        _emit(res)
        return 0 if res.get("ok") else 1

    if ns.cmd == "hook-template":
        _emit(
            generate_hook_template(
                ns.template_kind,
                module_name=ns.module_name,
                target_symbol=ns.target_symbol,
                offset=ns.offset,
                arg_count=ns.arg_count,
                max_bytes=ns.max_bytes,
                max_items=ns.max_items,
                out_path=ns.out_path,
            )
        )
        return 0

    if ns.cmd == "web":
        _emit(analyze_web_or_electron(ns.target, extract_dir=ns.extract_dir))
        return 0

    if ns.cmd == "extract-asar":
        _emit(extract_asar_archive(ns.asar_path, ns.out_dir))
        return 0

    if ns.cmd == "protocol":
        _emit(infer_protocol(ns.target, scaffold_out=ns.scaffold_out, ksy_out=ns.ksy_out))
        return 0

    if ns.cmd == "exposure":
        res = audit_exposure(ns.target, sarif_out=ns.sarif_out)
        _emit(res)
        if ns.max_exposure is not None and int(res["exposure_score"]) > ns.max_exposure:
            return 2
        return 0

    if ns.cmd == "pe-xref":
        _emit(find_pe_string_xrefs(ns.target, ns.needle, encoding=ns.encoding, max_hits=ns.max))
        return 0

    if ns.cmd == "pe-rsrc":
        _emit(extract_pe_resources(ns.target, max_items=ns.max))
        return 0

    if ns.cmd == "container":
        _emit(inspect_container_blob(ns.target, block_size=ns.block_size))
        return 0

    if ns.cmd == "diff":
        _emit(diff_artifacts(ns.target_a, ns.target_b, max_byte_ranges=ns.max_ranges))
        return 0

    if ns.cmd == "fw-diff":
        base_int = int(ns.base, 0) if ns.base else None
        res = diff_firmware_images(
            ns.firmware_a,
            ns.firmware_b,
            block_size=ns.block_size,
            max_blocks=ns.max_blocks,
            entropy_threshold=ns.entropy_threshold,
            base_address=base_int,
            out_html=ns.out_html,
        )
        if ns.workspace:
            ev = EvidenceLedger(ns.workspace).record(
                tool="fw-diff",
                target=f"{res['firmware_a']['name']} -> {res['firmware_b']['name']}",
                backend="builtin_fw_diff",
                data=res["summary"],
            )
            res["evidence_id"] = ev["evidence_id"]
        _emit(res)
        return 0

    if ns.cmd == "bus-cluster":
        res = cluster_bus_frames(
            ns.target,
            min_cluster_size=ns.min_cluster_size,
            out_html=ns.out_html,
            out_ksy_dir=ns.out_ksy_dir,
        )
        if ns.workspace:
            ev = EvidenceLedger(ns.workspace).record(
                tool="bus-cluster",
                target=res["target"],
                backend="builtin_bus_cluster",
                data={"total_frames": res["total_frames"], "cluster_count": res["cluster_count"]},
            )
            res["evidence_id"] = ev["evidence_id"]
        _emit(res)
        return 0

    if ns.cmd == "annotate":
        _emit(
            EvidenceLedger(ns.workspace).annotate(
                ns.target,
                ns.key,
                ns.label,
                note=ns.note,
                kind=ns.kind,
            )
        )
        return 0

    if ns.cmd == "handoff":
        _emit(EvidenceLedger(ns.workspace).export_handoff(out_md=ns.out_md))
        return 0

    if ns.cmd == "rea":
        if ns.rea_cmd == "status":
            _emit(rea_status())
            return 0
        if ns.rea_cmd == "search":
            _emit(search_rea_tools(query=ns.query, domain=ns.domain))
            return 0
        if ns.rea_cmd == "run":
            extra = [a for a in ns.rea_args if a != "--"]
            res = run_rea_command(
                ns.command,
                args=extra,
                json_output=not ns.no_json,
                dry_run=ns.dry_run,
                timeout_sec=ns.timeout,
            )
            if ns.workspace and not res.get("dry_run"):
                ev = EvidenceLedger(ns.workspace).record(
                    tool=f"rea:{ns.command}",
                    target=" ".join(extra),
                    backend=f"morluto/rea({res.get('rea_mode', 'unknown')})",
                    data=res,
                )
                res["evidence_id"] = ev["evidence_id"]
            _emit(res)
            return 0 if (res.get("dry_run") or res.get("ok")) else 1

    if ns.cmd == "evidence":
        _emit(EvidenceLedger(ns.workspace).list_entries(limit=ns.limit))
        return 0

    if ns.cmd == "verify":
        verdict = verify_claim(ns.target, ns.claim_type, ns.expected, workspace=ns.workspace)
        _emit(verdict)
        return 0 if verdict["status"] == "VERIFIED" else 2

    if ns.cmd == "rebuild-check":
        res = verify_rebuild_vectors(
            ns.module_path,
            ns.func_name,
            ns.vectors_path,
            roundtrip_func=ns.roundtrip_func,
            oracle_cmd=ns.oracle_cmd,
        )
        _emit(res)
        return 0 if res["all_passed"] else 2

    if ns.cmd == "report":
        _emit(
            generate_investigation_report(
                ns.target,
                ns.out_dir,
                workspace=ns.workspace,
                ai_pack=ns.ai_pack,
            )
        )
        return 0

    if ns.cmd == "mcp":
        if ns.schema_stats:
            sz = schema_size_bytes()
            _emit(
                {
                    "tool_count": len(TOOLS),
                    "schema_bytes": sz,
                    "schema_kb": round(sz / 1024, 2),
                    "comparison_vs_raw_rea_kb": 1874.0,
                }
            )
            return 0
        return serve_stdio()

    return 1


if __name__ == "__main__":
    sys.exit(main())
