# agent-re-flow

**AI-Native Reverse Engineering CLI & Low-Token MCP Platform — Built on [`morluto/rea`](https://github.com/morluto/rea)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab.svg)](pyproject.toml)
[![Base Engine: REA v7.1.0](https://img.shields.io/badge/Base%20Engine-morluto%2Frea%20v7.1.0-f59e0b.svg)](https://github.com/morluto/rea)
[![Zero Runtime Deps](https://img.shields.io/badge/Runtime%20Deps-Zero%20(Stdlib)-10b981.svg)](pyproject.toml)
[![MCP Tools: 25](https://img.shields.io/badge/MCP-25%20Curated%20Tools%20(9.49KB)-6366f1.svg)](#mcp-server-25-curated-low-token-tools)

> **v0.3.0 — Unified Decompiler & Read-Only Dynamic Bridge + Interactive Zero-CDN HTML+SVG Dossier + Multi-Format Regression Suite.**  
> `agent-re-flow` wraps **`morluto/rea`**'s 20 tool families & 214+ deep-analysis commands behind a **9.49 KB (`9,715 B`) progressive-disclosure MCP shell (~197× smaller than raw REA's 1.83 MB schema)**. Built on pure Python 3.11+ stdlib (`dependencies = []`), it combines deterministic offline parsers (PE/PE32+, ELF, Mach-O, **WASM**, APK, ASAR, **PCAPNG/USBPcap**, **Motorola S-Record**, Intel HEX, UF2), **`capa`-style capability rules & toolchain/packer fingerprinting**, **unified Ghidra / Rizin / objdump / Frida read-only bridge (`decompiler_bridge.py`)**, **20-algorithm CRC + LOO labeled-action protocol inference + Kaitai Struct `.ksy` export**, **RTOS fingerprinting & bomb-protected carving**, **byte/structural diffing**, **SARIF 2.1.0 blue-team auditing**, **interactive zero-CDN HTML+SVG engineering dossiers**, **`IDA-NO-MCP`-style `--ai-pack` workspaces**, and a **compaction-safe `.agent-re/` knowledge graph with 11 mechanical claim checks**.

- **Docs Overview (GitHub Pages)**: https://linxi27667.github.io/agent-re-flow/

---

## What's New in `v0.3.0`

1. **Unified Optional Decompiler & Dynamic-Analysis Bridge (`decompiler_bridge.py`)**
   - Honest local backend probing across **Ghidra headless / MCP**, **Rizin / radare2**, **objdump / llvm-objdump**, and **Frida** (never fabricates tool availability).
   - Token-budgeted read-only query interface (`agent-re decompile` / MCP `decompile_query`) supporting `status`, `functions`, `strings_xrefs`, `disasm`, and `pseudocode` with explicit `max_items` / `max_lines` caps.
   - Deterministic offline mockable parsers for **Rizin JSON** (`aflj`/`izj`/`pdfj`), **GNU/LLVM `objdump` disassembly text**, and **Ghidra headless JSON exports** via `--offline-input`.
   - Strictly read-only authorized **Frida diagnostic & protocol-logging hook template generator** (`agent-re hook-template` / MCP `generate_hook_template`) supporting `native_trace`, `buffer_logger` (JSONL compatible with `agent-re protocol`), `export_enum`, and `objc_or_java_trace`.
2. **Interactive Zero-CDN Single-File HTML+SVG RE Dossier (`report.py`)**
   - Inline SVG **section / memory layout map** (PE, ELF, WASM, ESP-IDF partitions, or entropy regions) + **sliding-window Shannon entropy sparkline & bar chart**.
   - **Toolchain/packer pills** + **`capa`-style behavioral capability matrix** grouped by domain.
   - **Protocol CRC & field-layout byte-slot SVG** (auto-rendered for captures or `.agent-re/` ledger protocol evidence).
   - **Blue-team exposure score arc gauge** + **SARIF 2.1.0 findings table** (`error`/`warning`/`note`) with score-scope honesty & coverage gaps.
   - **Collapsible `.agent-re/` knowledge graph** (verified facts, hypotheses, annotations, open unknowns) with live client-side search & category filter — 100% self-contained with zero CDN requests.
3. **Multi-Format Synthetic Binary Regression Fixture Suite (`tests/test_v030_regression_suite.py`)**
   - End-to-end synthetic regression coverage across **PE, ELF, WASM, Intel HEX, Motorola S-Record, UF2, ASAR, and PCAPNG/USBPcap** through triage, capabilities, firmware, protocol, exposure/SARIF, decompiler bridge, interactive HTML dossier, CLI, and all 25 MCP tools.

---

## GitHub RE Ecosystem Synthesis (Clean-Room, MIT/Apache-2.0 Inspired)

| Upstream Inspiration | Concept Synthesized in `agent-re-flow v0.3.0` | Module |
| :--- | :--- | :--- |
| **`morluto/rea` (v7.1.0)** | Multi-target RE orchestrator, 20-family searchable bridge, byte/structural `diff` & Evidence boundaries | `rea_bridge.py`, `rea_catalog.py`, `diff_engine.py` |
| **Ghidra / Rizin / Frida / binutils** | Unified token-budgeted read-only decompiler bridge, offline JSON/text parsers & passive Frida templates | `decompiler_bridge.py`, `disasm_bridge.py` |
| **`mandiant/capa` & `Detect-It-Easy`** | Declarative behavioral capability rules (14 families) & compiler/runtime/packer/MCU-SDK fingerprinting | `capabilities.py` |
| **`emirmrkaljevic/usb-rea` & `kaitai-io`** | PCAPNG/USBPcap stripping, 20 checksums (trailing + interior), LOO cross-validated action fits & `.ksy` export | `protocol.py` |
| **`ReFirmLabs/binwalk` v3 & `unblob`** | 26+ signatures with validation guards, S-Record decoding, RTOS fingerprinting & bomb-protected carving | `firmware.py` |
| **`qybaihe/bla`** | Blue-team 0–100 score, defense-score honesty (`score_scope`, coverage gaps, grade cap), dir audit & **SARIF 2.1.0** | `exposure_audit.py` |
| **`2akouwu/reverify` & `Dryxio/reagent`** | 11 mechanical claim checks (`VERIFIED`/`REFUTED`), inverse round-trip & live subprocess oracle parity | `ledger.py` |
| **`LING71671/open-reverselab`** | Persistent `.agent-re/` knowledge graph (`facts`, `hypotheses`, `annotations`, `unknowns`) & handoff snapshot | `ledger.py` |
| **`P4nda0s/IDA-NO-MCP`** | Grep-friendly `--ai-pack` workspace + interactive zero-CDN HTML+SVG engineering dossier | `report.py` |

---

## Why `agent-re-flow` on Top of `morluto/rea`?

| Dimension | Raw `morluto/rea` | `agent-re-flow v0.3.0` |
| :--- | :--- | :--- |
| **MCP Schema Footprint** | ~1.83 MB (`1,874 KB`, 214+ tools every turn) | **9.49 KB (`9,715 B`, 25 curated tools, ~197× smaller)** |
| **Offline Zero-Dep Triage** | Requires Node 22/24/26 + npm runtime | **Pure Python 3.11+ stdlib** (`dependencies = []`) — PE/ELF/Mach-O/WASM/APK/ASAR/PCAPNG/SREC/HEX/UF2 |
| **Decompiler & Dynamic Bridge** | External MCP servers with large schemas | Unified `decompile` / `hook-template` adapter across Ghidra, Rizin, objdump & Frida + offline mockable parsers |
| **Behavioral & Toolchain ID** | External provider dependent | Built-in `capa`-style 14-family rules + UPX/PyInstaller/Rust/Go/MSVC/Qt/Flutter/RTOS fingerprinting |
| **Embedded MCU Firmware** | Generic extraction | Cortex-M vectors, ESP-IDF, HEX/SREC/UF2, RTOS/middleware hints, safe carving & `agent-mcu-flow` export |
| **Serial / USB / Industrial Protocols** | PCAP endpoint comparison | PCAPNG/USBPcap parsing, 20 CRCs (trailing + interior), LOO labeled-action fits, Python dissector & `.ksy` |
| **Anti-Hallucination & Compaction** | One-shot evidence output | `.agent-re/` knowledge graph, `handoff` rollover snapshot, **11 `verify` claims** & round-trip/oracle `rebuild-check` |
| **Reporting & Blue-Team Audit** | Single-artifact JSON/text | Interactive zero-CDN HTML+SVG dossier (memory map, entropy sparkline, CRC diagram, gauge, filterable KG) + **SARIF 2.1.0** |

---

## Quick Start

```bash
# Install with uv (zero mandatory third-party runtime dependencies)
uv sync --extra dev

# 0. Honest environment probe (22 engines + decompiler bridge probe)
uv run agent-re doctor
uv run agent-re decompile --action status

# 1. Universal static triage (toolchains & capabilities) + Evidence Ledger
uv run agent-re triage path/to/target.exe --workspace .

# 2. Unified read-only decompiler/disasm query (live or deterministic offline JSON/text fixture)
uv run agent-re decompile path/to/target.elf --action functions --backend auto --max-items 60
uv run agent-re decompile --action pseudocode --offline-input ghidra_export.json --max-lines 120

# 3. Read-only authorized Frida diagnostic / protocol-logging hook template
uv run agent-re hook-template buffer_logger --module kernel32.dll --symbol WriteFile --max-bytes 128 --out trace.js

# 4. Byte-level & structural diff (patch diffing or single-property GUI container diffing)
uv run agent-re diff path/to/before.bin path/to/after.bin

# 5. Desktop PE string xrefs, Win32 .rsrc menu/dialog IDs & unknown container fingerprinting
uv run agent-re pe-xref path/to/app.exe "MAGIC"
uv run agent-re pe-rsrc path/to/res.dll
uv run agent-re container path/to/project.dat

# 6. Embedded MCU firmware (HEX/SREC/UF2/bin) + RTOS hints + safe carving + agent-mcu-flow export
uv run agent-re firmware path/to/fw.srec --carve-dir ./carved --export-mcu-hints re_hardware_hints.json

# 7. Wire / serial / USB / PCAPNG protocol inference + Python dissector & Kaitai Struct (.ksy)
uv run agent-re protocol captures/usb.pcapng --scaffold-out dissector.py --ksy-out proto.ksy

# 8. Blue-team exposure audit (file or release dir) + SARIF 2.1.0 + CI ceiling gate
uv run agent-re exposure path/to/release_dir --sarif-out exposure.sarif --max-exposure 40

# 9. Mechanical claim verification (11 types) & differential rebuild oracle (+ round-trip)
uv run agent-re verify path/to/app.exe has_bytes 0x400:637c777b --workspace .
uv run agent-re verify path/to/app.exe has_capability crypto/symmetric-block --workspace .
uv run agent-re rebuild-check codec.py encode vectors.json --roundtrip-func decode

# 10. Context-compaction knowledge graph annotations & handoff snapshot
uv run agent-re annotate path/to/app.exe 0x1000 decrypt_entry --workspace . --note "AES key setup"
uv run agent-re handoff --workspace . --out-md HANDOFF.md

# 11. Interactive zero-CDN HTML+SVG dossier + Markdown + JSON + IDA-NO-MCP AI workspace pack
uv run agent-re report path/to/target.exe --out-dir ./re_report --workspace . --ai-pack

# 12. Escalate on demand to morluto/rea (without bloating MCP context)
uv run agent-re rea search firmware
uv run agent-re rea run analyze path/to/target --dry-run
```

---

## MCP Server (25 Curated Low-Token Tools)

```bash
uv run agent-re mcp
uv run agent-re mcp --schema-stats   # 25 tools, 9,715 bytes (9.49 KB)
```

| Category | MCP Tools |
| :--- | :--- |
| **Readiness & Triage** | `doctor`, `triage_artifact`, `inspect_container`, `extract_strings`, `list_symbols`, `disassemble_binary` |
| **Unified Decompiler & Dynamic Templates** | `decompile_query`, `generate_hook_template` |
| **Desktop PE Xrefs & Resources** | `pe_string_xrefs`, `extract_pe_resources` |
| **Differential Analysis** | `diff_artifacts` |
| **Firmware & Protocol** | `analyze_firmware`, `infer_protocol` |
| **Web & Electron** | `analyze_web_electron`, `extract_asar` |
| **REA Base Bridge** | `rea_status`, `rea_search_tools`, `rea_run` |
| **Evidence, Knowledge Graph & Verification** | `evidence_list`, `evidence_record`, `verify_claim`, `verify_rebuild`, `workspace_handoff` |
| **Defense & Reporting** | `audit_exposure`, `generate_report` |

---

## CI Workflow Template

A ready-to-use GitHub Actions workflow template is maintained at [`docs/ci-workflow.yml`](docs/ci-workflow.yml) (running `ruff check`, `pytest -v`, and v0.3.0 CLI/MCP smoke checks on Ubuntu & Windows). To enable GitHub Actions on a fork or repository using a token with `workflow` scope, copy it once to `.github/workflows/ci.yml`.

---

## Authorized Use & Security Boundary

`agent-re-flow` is intended strictly for authorized software interoperability, embedded firmware recovery, security research, CTF education, and defensive hardening of your own releases. Hook templates are strictly passive/read-only diagnostic loggers. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for clean-room attribution.

## License

[MIT](LICENSE) © 2026 Jeason Liu (`linxi27667`)
