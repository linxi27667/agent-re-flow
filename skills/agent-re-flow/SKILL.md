---
name: agent-re-flow
description: Evidence-first reverse engineering & defensive exposure auditing workflow powered by agent-re-flow v0.2.0 and morluto/rea v7.1.0. Use for PE/ELF/Mach-O/WASM/APK/ASAR/PCAPNG triage, toolchain/packer & capa-style capability detection, PE string xref & Win32 .rsrc ID extraction (WM_COMMAND automation), container fingerprinting, byte/structural diffing, ARM Cortex-M & ESP-IDF firmware (HEX/SREC/UF2, RTOS, safe carving), serial/USB/Modbus protocol & 20-CRC inference + Kaitai .ksy export, blue-team anti-RE exposure auditing (SARIF 2.1.0 + dir audit), 11-type claim verification, compaction-safe knowledge graph handoff, and IDA-NO-MCP-style --ai-pack reporting. Authorized interoperability, research, firmware recovery, and defensive hardening ONLY.
---

# agent-re-flow Skill (v0.2.0 — 6-Stage Evidence-First RE Protocol)

- **SSOT Repo**: `C:\LinxiProjects\01-Agent\agent-re-flow` (`uv run agent-re ...`, built on `morluto/rea v7.1.0`, 23 MCP tools / `8.30 KB`)
- **Obsidian Runbook**: `C:\Users\juncheng.liu\Desktop\Obsidian_Knowledge_Vault\06-工具\逆向工程\02、AI驱动逆向工程与代码化接管完整复用手册（agent-re-flow与REA底座）.md`
- **Obsidian Textbook**: `C:\Users\juncheng.liu\Desktop\Obsidian_Knowledge_Vault\04-系统知识\06-软件工程\07-AI时代的工程方法与Agent指挥\05、软件与工业协议逆向工程零基础教学：从静态剖析、动态验证到代码化接管.md`

## Workflow (Stage 0–5)

1. **Stage 0 — Readiness**: `uv run agent-re doctor` (22 probed engines; trust only probed backends; never fabricate disassembly).
2. **Stage 1 — Isolate & Triage**: Copy target to an isolated workspace; run `uv run agent-re triage <target> --workspace <case>` (returns format, toolchains/packers, and 14-family capabilities), `uv run agent-re container <target>`, and `uv run agent-re diff <before> <after>` for single-property or patch diffs.
3. **Stage 2 — Domain Deep Dive** (zero-dependency core first):
   - Desktop PE/DLL: `agent-re pe-xref <exe> "<magic>"`, `agent-re pe-rsrc <dll>` (`RT_MENU`/`RT_DIALOG`/`RT_STRING` command IDs for `WM_COMMAND`).
   - Strings & crypto constants: `agent-re strings <target>`.
   - MCU firmware: `agent-re firmware <fw> --carve-dir ./carved --export-mcu-hints re_hardware_hints.json` (HEX/SREC/UF2/bin, RTOS/middleware hints, bomb-protected carving).
   - Wire/serial/USB/PCAPNG frames: `agent-re protocol <capture> --scaffold-out dissector.py --ksy-out proto.ksy` (20 CRCs trailing+interior, LOO labeled-action fits).
   - Web/Electron: `agent-re web <asar_or_js> --extract-dir <out>`.
4. **Stage 3 — Escalate to `morluto/rea`**: Only when deep decompilation or dynamic instrumentation is needed: `agent-re rea search <kw>` -> `agent-re rea run <cmd> --dry-run` -> `agent-re rea run <cmd> --workspace <case>`.
5. **Stage 4 — Verify, Annotate & Rollover**:
   - 11 claim types: `agent-re verify <target> <format_is|has_string|has_import|has_export|has_crypto|has_bytes|pe_rsrc_id|has_capability|exposure_max_score|cortex_m_reset|protocol_checksum> <expected> --workspace <case>`.
   - Differential rebuild + round-trip/oracle: `agent-re rebuild-check <mod.py> <fn> <vectors.json> --roundtrip-func <inv_fn>`.
   - Context-compaction survival: `agent-re annotate <target> <addr_or_sym> <label> --workspace <case>` and `agent-re handoff --workspace <case> --out-md HANDOFF.md`.
6. **Stage 5 — Exposure Audit & Report**: `agent-re exposure <file_or_dir> --sarif-out exposure.sarif --max-exposure 40`, `agent-re report <target> --out-dir <out> --workspace <case> --ai-pack`; document **Unknowns & Boundaries**.

## Iron Rules

- Authorized targets only; zero license/DRM bypass.
- Zero hardcoded vendor keys or real passwords (use runtime dynamic derivation from local authorized binaries + repo scan tests).
- Stop-loss: abort blind hex-dump loops after 2 unproductive turns; pivot to `agent-re diff`, single-property GUI diffing, or `argc`/`argv` entry checks.
- Launch automated GUI subprocesses with `__COMPAT_LAYER=RunAsInvoker` and clean up only spawned PIDs.
