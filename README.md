# agent-re-flow

**AI-Native Reverse Engineering CLI & Low-Token MCP Platform — Built on [`morluto/rea`](https://github.com/morluto/rea)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab.svg)](pyproject.toml)
[![Base Engine: REA v7.1.0](https://img.shields.io/badge/Base%20Engine-morluto%2Frea%20v7.1.0-f59e0b.svg)](https://github.com/morluto/rea)
[![Zero Runtime Deps](https://img.shields.io/badge/Runtime%20Deps-Zero%20(Stdlib)-10b981.svg)](pyproject.toml)
[![MCP Tools: 23](https://img.shields.io/badge/MCP-23%20Curated%20Tools%20(8.30KB)-6366f1.svg)](#mcp-server-23-curated-low-token-tools)

> **v0.2.0 — Built on REA, synthesizing the best open-source GitHub RE patterns into a zero-dependency Python 3.11+ core.**  
> `agent-re-flow` wraps **`morluto/rea`**'s 20 tool families & 214+ deep-analysis commands behind an **8.30 KB (`8,495 B`) progressive-disclosure MCP shell (~226× smaller than raw REA's 1.83 MB schema)**. It combines offline deterministic parsers (PE/PE32+, ELF, Mach-O, **WASM**, APK, ASAR, **PCAPNG/USBPcap**, **Motorola S-Record**, Intel HEX, UF2), **`capa`-style capability rules & toolchain/packer fingerprinting**, **20-algorithm CRC + LOO labeled-action protocol inference + Kaitai Struct `.ksy` export**, **RTOS fingerprinting & safe bomb-protected carving**, **byte/structural diffing**, **SARIF 2.1.0 blue-team auditing**, **`IDA-NO-MCP`-style `--ai-pack` workspaces**, and a **compaction-safe `.agent-re/` knowledge graph with 11 mechanical claim checks**.

---

## GitHub RE Ecosystem Synthesis (Clean-Room, MIT/Apache-2.0 Inspired)

| Upstream Inspiration | Concept Synthesized in `agent-re-flow v0.2.0` | Module |
| :--- | :--- | :--- |
| **`morluto/rea` (v7.1.0)** | Multi-target RE orchestrator, 20-family searchable bridge, byte/structural `diff` & Evidence boundaries | `rea_bridge.py`, `rea_catalog.py`, `diff_engine.py` |
| **`mandiant/capa` & `Detect-It-Easy`** | Declarative behavioral capability rules (14 families) & compiler/runtime/packer/MCU-SDK fingerprinting | `capabilities.py` |
| **`emirmrkaljevic/usb-rea` & `kaitai-io`** | PCAPNG/USBPcap stripping, 20 checksums (trailing + interior), LOO cross-validated action fits & `.ksy` export | `protocol.py` |
| **`ReFirmLabs/binwalk` v3 & `unblob`** | 26+ signatures with validation guards, S-Record decoding, RTOS fingerprinting & bomb-protected carving | `firmware.py` |
| **`qybaihe/bla`** | Blue-team 0–100 score, defense-score honesty (`score_scope`, coverage gaps, grade cap), dir audit & **SARIF 2.1.0** | `exposure_audit.py` |
| **`2akouwu/reverify` & `Dryxio/reagent`** | 11 mechanical claim checks (`VERIFIED`/`REFUTED`), inverse round-trip & live subprocess oracle parity | `ledger.py` |
| **`LING71671/open-reverselab`** | Persistent `.agent-re/` knowledge graph (`facts`, `hypotheses`, `annotations`, `unknowns`) & handoff snapshot | `ledger.py` |
| **`P4nda0s/IDA-NO-MCP`** | Grep-friendly `--ai-pack` workspace (`AGENTS.md`, `INDEX.md`, `strings.txt`, `imports_exports.json`, `capabilities.json`, `disasm_summary.asm`) | `report.py` |

---

## Why `agent-re-flow` on Top of `morluto/rea`?

| Dimension | Raw `morluto/rea` | `agent-re-flow v0.2.0` |
| :--- | :--- | :--- |
| **MCP Schema Footprint** | ~1.83 MB (`1,874 KB`, 214+ tools every turn) | **8.30 KB (`8,495 B`, 23 curated tools, ~226× smaller)** |
| **Offline Zero-Dep Triage** | Requires Node 22/24/26 + npm runtime | **Pure Python 3.11+ stdlib** (`dependencies = []`) — PE/ELF/Mach-O/WASM/APK/ASAR/PCAPNG/SREC/HEX/UF2 |
| **Behavioral & Toolchain ID** | External provider dependent | Built-in `capa`-style 14-family rules + UPX/PyInstaller/Rust/Go/MSVC/Qt/Flutter/RTOS fingerprinting |
| **Embedded MCU Firmware** | Generic extraction | Cortex-M vectors, ESP-IDF, HEX/SREC/UF2, RTOS/middleware hints, safe carving & `agent-mcu-flow` export |
| **Serial / USB / Industrial Protocols** | PCAP endpoint comparison | PCAPNG/USBPcap parsing, 20 CRCs (trailing + interior), LOO labeled-action fits, Python dissector & `.ksy` |
| **Anti-Hallucination & Compaction** | One-shot evidence output | `.agent-re/` knowledge graph, `handoff` rollover snapshot, **11 `verify` claims** & round-trip/oracle `rebuild-check` |
| **Defensive Blue-Team Audit** | Single-artifact exposure check | File + release directory auditing, defense-score honesty caps, `--max-exposure` CI gate & **SARIF 2.1.0** |

---

## Quick Start

```bash
# Install with uv (zero mandatory third-party runtime dependencies)
uv sync --extra dev

# 0. Honest environment probe (22 engines: REA, Node, binutils, Ghidra, IDA, Rizin, Frida, JADX, x64dbg, binwalk, capa, diec, unblob, ksc, usb-rea, bla)
uv run agent-re doctor

# 1. Universal static triage (now includes toolchains & capabilities) + Evidence Ledger
uv run agent-re triage path/to/target.exe --workspace .

# 2. Byte-level & structural diff (patch diffing or single-property GUI container diffing)
uv run agent-re diff path/to/before.bin path/to/after.bin

# 3. Desktop PE string xrefs, Win32 .rsrc menu/dialog IDs & unknown container fingerprinting
uv run agent-re pe-xref path/to/app.exe "MAGIC"
uv run agent-re pe-rsrc path/to/res.dll
uv run agent-re container path/to/project.dat

# 4. Embedded MCU firmware (HEX/SREC/UF2/bin) + RTOS hints + safe carving + agent-mcu-flow export
uv run agent-re firmware path/to/fw.srec --carve-dir ./carved --export-mcu-hints re_hardware_hints.json

# 5. Wire / serial / USB / PCAPNG protocol inference + Python dissector & Kaitai Struct (.ksy)
uv run agent-re protocol captures/usb.pcapng --scaffold-out dissector.py --ksy-out proto.ksy

# 6. Blue-team exposure audit (file or release dir) + SARIF 2.1.0 + CI ceiling gate
uv run agent-re exposure path/to/release_dir --sarif-out exposure.sarif --max-exposure 40

# 7. Mechanical claim verification (11 types) & differential rebuild oracle (+ round-trip)
uv run agent-re verify path/to/app.exe has_bytes 0x400:637c777b --workspace .
uv run agent-re verify path/to/app.exe has_capability crypto/symmetric-block --workspace .
uv run agent-re rebuild-check codec.py encode vectors.json --roundtrip-func decode

# 8. Context-compaction knowledge graph annotations & handoff snapshot
uv run agent-re annotate path/to/app.exe 0x1000 decrypt_entry --workspace . --note "AES key setup"
uv run agent-re handoff --workspace . --out-md HANDOFF.md

# 9. Zero-CDN HTML+SVG + Markdown + JSON + IDA-NO-MCP-style grep-friendly AI workspace pack
uv run agent-re report path/to/target.exe --out-dir ./re_report --workspace . --ai-pack

# 10. Escalate on demand to morluto/rea (without bloating MCP context)
uv run agent-re rea search firmware
uv run agent-re rea run analyze path/to/target --dry-run
```

---

## MCP Server (23 Curated Low-Token Tools)

```bash
uv run agent-re mcp
uv run agent-re mcp --schema-stats   # 23 tools, 8,495 bytes (8.30 KB)
```

| Category | MCP Tools |
| :--- | :--- |
| **Readiness & Triage** | `doctor`, `triage_artifact`, `inspect_container`, `extract_strings`, `list_symbols`, `disassemble_binary` |
| **Desktop PE Xrefs & Resources** | `pe_string_xrefs`, `extract_pe_resources` |
| **Differential Analysis** | `diff_artifacts` |
| **Firmware & Protocol** | `analyze_firmware`, `infer_protocol` |
| **Web & Electron** | `analyze_web_electron`, `extract_asar` |
| **REA Base Bridge** | `rea_status`, `rea_search_tools`, `rea_run` |
| **Evidence, Knowledge Graph & Verification** | `evidence_list`, `evidence_record`, `verify_claim`, `verify_rebuild`, `workspace_handoff` |
| **Defense & Reporting** | `audit_exposure`, `generate_report` |

---

## Authorized Use & Security Boundary

`agent-re-flow` is intended strictly for authorized software interoperability, embedded firmware recovery, malware/security research, CTF education, and defensive hardening of your own releases. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for clean-room attribution.

## License

[MIT](LICENSE) © 2026 Jeason Liu (`linxi27667`)
