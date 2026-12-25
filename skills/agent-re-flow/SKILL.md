---
name: agent-re-flow
description: Evidence-first reverse engineering & defensive exposure auditing workflow powered by agent-re-flow and morluto/rea. Use for PE/ELF/Mach-O binary triage, ARM Cortex-M & ESP-IDF firmware inspection, Electron ASAR / JS bundle analysis, serial/USB/Modbus binary protocol & CRC inference, blue-team anti-RE exposure auditing, deterministic claim verification, and differential rebuild validation.
---

# agent-re-flow Skill (6-Stage Evidence-First RE Protocol)

## Stage 0 — Environment Readiness
Run `agent-re doctor` (or MCP `doctor`) first to inspect which engines are installed (`morluto/rea`, local `objdump`/`readelf`/`nm`, Ghidra, IDA, Rizin, Frida, JADX, x64dbg, `usb-rea`, `bla`). Never assume a backend is present without checking.

## Stage 1 — Deterministic Static Triage & Evidence Chain
Run `agent-re triage <target> --workspace .` to record SHA-256, container kind, entropy, headers, sections, imports/exports, security mitigations, and PDB leaks into `.agent-re/ledger.json`.

## Stage 2 — Domain Deep Dive
- **Native PE/ELF**: `agent-re strings <target>` + `agent-re symbols <target>` + `agent-re disasm <target> --symbol <fn>`
- **Desktop PE Xrefs, `.rsrc` & Containers**: `agent-re pe-xref <exe> "<magic>"` + `agent-re pe-rsrc <dll>` (`RT_MENU`/`RT_DIALOG`/`RT_STRING` command IDs for `WM_COMMAND`) + `agent-re container <blob>` (magic/entropy/block alignment). See `docs/DESKTOP_AND_CONTAINER_RE_PLAYBOOK.md`.
- **MCU / IoT Firmware (`.bin`/`.hex`/`.uf2`)**: `agent-re firmware <target> --export-mcu-hints hints.json` (decodes Cortex-M vector tables, ESP-IDF images/partitions, binwalk signatures, entropy profile, MMIO hints)
- **Web / Electron (`.asar`/`.js`)**: `agent-re web <target> --extract-dir <out>`
- **Wire / Serial / USB / Industrial Frames**: `agent-re protocol <capture> --scaffold-out dissector.py`

## Stage 3 — Escalation to `morluto/rea` Base Engine
When deep decompilation (Ghidra/IDA/Hopper/JADX) or dynamic instrumentation (Frida/GDB/Rizin/Browser) is required:
1. Search REA's 20 tool families without schema bloat: `agent-re rea search <keyword>`
2. Preview invocation: `agent-re rea run <command> <args...> --dry-run`
3. Execute and log into ledger: `agent-re rea run <command> <args...> --workspace .`

## Stage 4 — Mechanical Verification (Zero Hallucination)
- Verify atomic claims: `agent-re verify <target> <format_is|has_string|has_import|has_crypto|cortex_m_reset|protocol_checksum> <expected> --workspace .`
- Verify reconstructed code against golden I/O vectors: `agent-re rebuild-check <rebuilt.py> <func> <vectors.json>`

## Stage 5 — Blue-Team Exposure Audit & Report Delivery
- Grade exposure of your own release: `agent-re exposure <target>`
- Export offline zero-CDN HTML+SVG & Markdown dossier: `agent-re report <target> --out-dir <out>`
- Always document **Explicit Unknowns & Boundaries** alongside verified evidence IDs.
