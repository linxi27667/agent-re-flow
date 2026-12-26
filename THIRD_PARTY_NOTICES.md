# Third-Party Notices & Clean-Room Attribution

`agent-re-flow` is an original MIT-licensed Python CLI and MCP orchestration platform built as a thin, low-token, evidence-first engineering layer on top of **`morluto/rea`** and inspired by the open-source AI reverse-engineering ecosystem.

No GPL/AGPL source code is copied into this repository. All parsers, capability/toolchain detectors, diff engines, protocol inference routines, firmware analyzers/carvers, exposure checks, ledgers, and report generators in `src/agent_re_flow/` are clean-room implementations using the Python standard library.

## Base Engine Integration

- **REA (`morluto/rea` / `rea-agents` v7.1.0)** — MIT License  
  https://github.com/morluto/rea  
  Used as the primary external deep-analysis & dynamic-runtime orchestrator via `rea_bridge.py` and indexed by its 20 official `TOOL_FAMILY_IDS` and core CLI commands in `rea_catalog.py`.

## Architectural & Design Inspiration (Clean-Room, No Copied Source)

- **`mandiant/capa`** (Apache-2.0) — Declarative behavioral capability identification concept (`capabilities.py`).
- **`horsicq/Detect-It-Easy`** (MIT) — Static compiler, runtime, packer, and SDK fingerprinting concept (`capabilities.py`).
- **`emirmrkaljevic/usb-rea`** (MIT) — PCAPNG/USBPcap stripping, 20-algorithm CRC/checksum inference (trailing & interior self-zeroed), leave-one-out labeled-action linear fits vs lookup tables, and standalone Python dissector scaffolding (`protocol.py`).
- **`kaitai-io/kaitai_struct`** (MIT) — Declarative `.ksy` binary format schema export (`protocol.py`).
- **`ReFirmLabs/binwalk`** (MIT) & **`onekey-sec/unblob`** (MIT) — Embedded firmware magic signature scanning, validation guards, RTOS fingerprinting, S-Record decoding, and safe bomb-protected carving (`firmware.py`).
- **`qybaihe/bla`** (MIT) — Defensive counter-REA exposure auditing, defense-score honesty caps, coverage gaps, release directory auditing, and SARIF 2.1.0 output (`exposure_audit.py`).
- **`LING71671/open-reverselab`** (Apache-2.0) — Red/Blue dual-mode workspace and persistent knowledge graph annotations (`ledger.py`).
- **`2akouwu/reverify`** — "AI proposes, deterministic tools decide" mechanical claim verification & context-compaction handoff rollover (`ledger.py`).
- **`Dryxio/reagent`** — Differential rebuild verification, inverse round-trip checks, and live oracle parity (`ledger.py::verify_rebuild_vectors`).
- **`P4nda0s/IDA-NO-MCP`** — Grep-friendly text/JSON AI workspace pack (`AGENTS.md`, `INDEX.md`, `strings.txt`, `imports_exports.json`, `capabilities.json`, `disasm_summary.asm`) (`report.py`).
- **`Ersith/dsh-mcp-rea`** & **`cyberkaida/reverse-engineering-assistant` (ReVa)** (Apache-2.0) — Low-token thin-shell MCP & atomic progressive-disclosure pattern (`mcp_server.py`).
- **Companion MCP Ecosystem (Referenced & Forked Separately)**: `mrexodia/ida-pro-mcp` (MIT), `HexRaysSA/ida-mcp` (MIT), `LaurieWired/GhidraMCP` (Apache-2.0), `bethington/ghidra-mcp` (Apache-2.0), `clearbluejar/pyghidra-mcp` (Apache-2.0), `duty1g/x64dbg-mcp-server` (MIT), `radareorg/radare2-mcp` (MIT), `zinja-coder/jadx-ai-mcp` (Apache-2.0), `zinja-coder/apktool-mcp-server` (Apache-2.0), `dnakov/frida-mcp` (MIT).
