---
name: agent-re-flow
description: Evidence-first reverse engineering & defensive exposure auditing workflow powered by agent-re-flow v0.4.0 and morluto/rea v7.1.0. Use for PE/ELF/Mach-O/WASM/APK/ASAR/PCAPNG triage, stripped Cortex-M/ESP32 MMIO peripheral & CMSIS-SVD cross-referencing (Thumb-2 MOVW/MOVT + LDR literal pools), zero-dep XOR/stack-string/Base64/Hex/Zlib/Gzip & 39-signature crypto/CRC deobfuscation, toolchain/packer & capa-style capability detection, unified Ghidra/Rizin/objdump/Frida read-only bridge, PE string xref & Win32 .rsrc ID extraction, byte/structural diffing, serial/USB/Modbus protocol & 20-CRC inference + Kaitai .ksy export, blue-team exposure auditing (SARIF 2.1.0), 13-type claim verification, compaction-safe knowledge graph handoff, and interactive zero-CDN HTML+SVG dossier / --ai-pack reporting. Authorized interoperability, research, firmware recovery, and defensive hardening ONLY.
---

# agent-re-flow Skill (v0.4.0 — 6-Stage Evidence-First RE Protocol)

- **Repository**: `https://github.com/linxi27667/agent-re-flow` (`uv run agent-re ...`, built on `morluto/rea v7.1.0`, 27 curated MCP tools / `10.53 KB`, `10,780 B`)
- **Runtime**: Pure Python 3.11+ standard library (`dependencies = []`)

## Workflow (Stage 0–5)

1. **Stage 0 — Readiness**: `uv run agent-re doctor` and `uv run agent-re decompile --action status` (trust only honestly probed backends; never fabricate disassembly or pseudocode).
2. **Stage 1 — Isolate & Triage**: Copy target to an isolated workspace; run `uv run agent-re triage <target> --workspace <case>` (format, toolchains/packers, 14-family capabilities), `uv run agent-re container <target>`, and `uv run agent-re diff <before> <after>` for single-property or patch diffs.
3. **Stage 2 — Domain Deep Dive** (zero-dependency core first):
   - Stripped MCU MMIO & SVD cross-ref: `agent-re firmware-mmio <fw> --mcu auto [--svd chip.svd] --export-mcu-hints re_hardware_hints.json --workspace <case>` (STM32F1/F4/G4/H7, MSPM0, ESP32/S3, Thumb-2 `MOVW`/`MOVT` + `LDR [PC]` + register/bitfield recovery).
   - Deobfuscation & crypto artifacts: `agent-re deobfuscate <target> [--crib <text>] [--xor-key <hex>] [--extract-dir ./unmasked] --workspace <case>` (single/rolling XOR, x86/Thumb stack strings, Base64/Hex/Zlib/Gzip, 39 crypto/CRC tables).
   - Desktop PE/DLL: `agent-re pe-xref <exe> "<magic>"`, `agent-re pe-rsrc <dll>` (`RT_MENU`/`RT_DIALOG`/`RT_STRING` command IDs for `WM_COMMAND`).
   - Strings & crypto constants: `agent-re strings <target>`.
   - MCU firmware carving: `agent-re firmware <fw> --carve-dir ./carved --export-mcu-hints re_hardware_hints.json` (HEX/SREC/UF2/bin, RTOS/middleware hints, bomb-protected carving).
   - Wire/serial/USB/PCAPNG frames: `agent-re protocol <capture> --scaffold-out dissector.py --ksy-out proto.ksy` (20 CRCs trailing+interior, LOO labeled-action fits).
   - Web/Electron: `agent-re web <asar_or_js> --extract-dir <out>`.
4. **Stage 3 — Unified Decompiler Bridge or `morluto/rea` Escalation**:
   - Token-budgeted read-only queries (live or offline JSON/text fixture): `agent-re decompile <target> --action functions|strings_xrefs|disasm|pseudocode --backend auto --max-lines 120`.
   - Read-only passive Frida diagnostic/buffer-logging templates: `agent-re hook-template native_trace|buffer_logger|export_enum|objc_or_java_trace --symbol <fn> --out trace.js`.
   - Escalate to `morluto/rea` only when needed: `agent-re rea search <kw>` -> `agent-re rea run <cmd> --dry-run` -> `agent-re rea run <cmd> --workspace <case>`.
5. **Stage 4 — Verify, Annotate & Rollover**:
   - 13 claim types: `agent-re verify <target> <format_is|has_string|has_import|has_export|has_crypto|has_bytes|pe_rsrc_id|has_capability|exposure_max_score|cortex_m_reset|protocol_checksum|touches_peripheral|has_obfuscated_string> <expected> --workspace <case>`.
   - Differential rebuild + round-trip/oracle: `agent-re rebuild-check <mod.py> <fn> <vectors.json> --roundtrip-func <inv_fn>`.
   - Context-compaction survival: `agent-re annotate <target> <addr_or_sym> <label> --workspace <case>` and `agent-re handoff --workspace <case> --out-md HANDOFF.md`.
6. **Stage 5 — Exposure Audit & Interactive Dossier**: `agent-re exposure <file_or_dir> --sarif-out exposure.sarif --max-exposure 40`, `agent-re report <target> --out-dir <out> --workspace <case> --ai-pack`; document **Unknowns & Boundaries**.

## Iron Rules

- Authorized targets only; zero license/DRM bypass and zero active memory-patching hook scripts.
- Zero hardcoded vendor keys or real passwords (use runtime dynamic derivation from local authorized binaries + repo scan tests).
- Stop-loss: abort blind hex-dump loops after 2 unproductive turns; pivot to `agent-re diff`, single-property GUI diffing, or `argc`/`argv` entry checks.
- Launch automated GUI subprocesses with `__COMPAT_LAYER=RunAsInvoker` and clean up only spawned PIDs.
