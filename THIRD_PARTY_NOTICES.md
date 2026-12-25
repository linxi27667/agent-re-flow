# Third-Party Notices & Clean-Room Attribution

`agent-re-flow` is an original MIT-licensed Python CLI and MCP orchestration platform built as a thin, low-token, evidence-first engineering layer on top of **`morluto/rea`** and inspired by the open-source AI reverse-engineering ecosystem.

No GPL/AGPL source code is copied into this repository. All parsers, protocol inference routines, firmware analyzers, exposure checks, ledgers, and report generators in `src/agent_re_flow/` are clean-room implementations using the Python standard library.

## Base Engine Integration

- **REA (`morluto/rea` / `rea-agents` v7.1.0)** — MIT License  
  https://github.com/morluto/rea  
  Used as the primary external deep-analysis & dynamic-runtime orchestrator via `rea_bridge.py` and indexed by its 20 official `TOOL_FAMILY_IDS` and core CLI commands in `rea_catalog.py`.

## Architectural & Design Inspiration (Clean-Room, No Copied Source)

- **`emirmrkaljevic/usb-rea`** (MIT) — Capture-to-protocol field/CRC inference and standalone Python driver/dissector scaffolding pattern (`protocol.py`).
- **`qybaihe/bla`** (MIT) — Defensive counter-REA exposure auditing concepts and hardening guidance (`exposure_audit.py`).
- **`ReFirmLabs/binwalk`** (MIT) — Embedded firmware magic signature scanning and entropy profiling concepts (`firmware.py`).
- **`LING71671/open-reverselab`** (Apache-2.0) — Red/Blue dual-mode workspace and persistent evidence knowledge base design (`ledger.py`).
- **`2akouwu/reverify`** — "AI proposes, deterministic tools decide" mechanical claim verification pattern (`ledger.py::verify_claim`).
- **`Dryxio/reagent`** — Differential rebuild verification against golden I/O vectors (`ledger.py::verify_rebuild_vectors`).
- **`Ersith/dsh-mcp-rea`** & **`P4nda0s/IDA-NO-MCP`** — Low-token thin-shell MCP & CLI-first progressive-disclosure pattern (`mcp_server.py`).
- **Companion MCP Ecosystem (Referenced & Forked Separately)**: `mrexodia/ida-pro-mcp` (MIT), `HexRaysSA/ida-mcp` (MIT), `LaurieWired/GhidraMCP` (Apache-2.0), `bethington/ghidra-mcp` (Apache-2.0), `cyberkaida/reverse-engineering-assistant` (Apache-2.0), `clearbluejar/pyghidra-mcp` (Apache-2.0), `duty1g/x64dbg-mcp-server` (MIT), `radareorg/radare2-mcp` (MIT), `zinja-coder/jadx-ai-mcp` (Apache-2.0), `zinja-coder/apktool-mcp-server` (Apache-2.0), `dnakov/frida-mcp` (MIT).
