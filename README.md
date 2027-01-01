# agent-re-flow

**AI-Native Reverse Engineering CLI & Low-Token MCP Platform — Built on [`morluto/rea`](https://github.com/morluto/rea)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab.svg)](pyproject.toml)
[![Base Engine: REA v7.1.0](https://img.shields.io/badge/Base%20Engine-morluto%2Frea%20v7.1.0-f59e0b.svg)](https://github.com/morluto/rea)
[![Zero Runtime Deps](https://img.shields.io/badge/Runtime%20Deps-Zero%20(Stdlib)-10b981.svg)](pyproject.toml)
[![MCP Tools: 27](https://img.shields.io/badge/MCP-27%20Curated%20Tools%20(10.53KB)-6366f1.svg)](#mcp-server-27-curated-low-token-tools)

> **v0.4.0 — Firmware MMIO Peripheral Cross-Referencer (`firmware-mmio` + CMSIS-SVD + Thumb-2 `MOVW`/`MOVT`) & Automated Zero-Dep Deobfuscation / Crypto-Artifact Unmasker (`deobfuscate`).**  
> `agent-re-flow` wraps **`morluto/rea`**'s 20 tool families & 214+ deep-analysis commands behind a **10.53 KB (`10,780 B`) progressive-disclosure MCP shell (~178× smaller than raw REA's 1.83 MB schema)**. Built on pure Python 3.11+ stdlib (`dependencies = []`), it combines deterministic offline parsers (PE/PE32+, ELF, Mach-O, **WASM**, APK, ASAR, **PCAPNG/USBPcap**, **Motorola S-Record**, Intel HEX, UF2), **stripped MCU MMIO peripheral/register/bitfield cross-referencing (`STM32F1/F4/G4/H7`, `MSPM0`, `ESP32/S3` + CMSIS-SVD XML)**, **single/rolling XOR + x86/Thumb stack-string + Base64/Hex/Zlib/Gzip + 39-signature crypto/CRC unmasking**, **`capa`-style capability rules & toolchain/packer fingerprinting**, **unified Ghidra / Rizin / objdump / Frida read-only bridge**, **20-algorithm CRC + LOO labeled-action protocol inference + Kaitai Struct `.ksy` export**, **SARIF 2.1.0 blue-team auditing**, **interactive zero-CDN HTML+SVG dossiers**, **`--ai-pack` workspaces**, and a **compaction-safe `.agent-re/` knowledge graph with 13 mechanical claim checks**.

- **Docs Overview (GitHub Pages)**: https://linxi27667.github.io/agent-re-flow/

---

## What's New in `v0.4.0`

1. **Firmware MMIO Peripheral Cross-Referencer (`firmware_mmio.py` / `agent-re firmware-mmio` / MCP `firmware_mmio`)**
   - Deterministically maps stripped **ARM Cortex-M (`STM32F1`, `STM32F4`, `STM32G4`, `STM32H7`, `TI MSPM0`) & `ESP32` / `ESP32-S3/C3/C6`** firmware images (`.bin`, `.hex`, `.srec`, `.uf2`, `.elf`) to exact hardware peripherals (`USART1`, `SPI1`, `CAN1`, `I2C1`, `TIM1`, `DMA1`, `FLASH`, `IWDG`, `RTC`, `ETH`, `RCC`, `GPIOA..K`, `SCS/SysTick/NVIC/SCB`), register offsets, and bitfields.
   - **Dual instruction & literal-pool discovery**: scans aligned 32-bit literal pools with **Thumb / Thumb-2 `LDR [PC, #imm]` code xref lookup** AND synthesizes **Thumb-2 `MOVW`/`MOVT` 32-bit immediate pairs** (common under GCC/Clang `-O2`), then inspects subsequent `LDR`/`STR [Rn, #imm]` accesses to recover touched register names & bitfields!
   - **Zero-dependency CMSIS-SVD XML parser (`xml.etree.ElementTree`)**: supports full `derivedFrom` peripheral inheritance, `<addressBlock>` spans, `<register>` offsets, `<field>` bit ranges (`bitRange` / `bitOffset+bitWidth` / `lsb+msb`), and DOCTYPE/ENTITY rejection.
   - Clusters adjacent MMIO xrefs into inferred functional driver/init regions and exports enriched `re_hardware_hints.json` compatible with **`agent-mcu-flow`**.
2. **Automated Lightweight Deobfuscation & Crypto-Artifact Scanner (`deobfuscate.py` / `agent-re deobfuscate` / MCP `deobfuscate_artifact`)**
   - **Single-byte XOR crib scanner** (all 255 keys with `0x00`/`0xFF` padding-boundary guards) + **rolling multi-byte XOR key recovery** (lengths 2..16 via key-independent differential crib matching, plus custom `--crib` and explicit `--xor-key`).
   - **Stack-string reconstructor**: recovers strings built inline via x86/x64 `MOV [ebp/rbp/rsp+disp], imm8/imm32`, `MOVABS r64, imm64`, and ARM Thumb `MOVS Rd, #imm8` + `STRB` sequences.
   - **Encoded & compressed payload extractor**: decodes embedded **Base64**, **Hex-ASCII**, and bomb-protected **Zlib / Gzip** streams with optional carving (`--extract-dir`).
   - **39-signature crypto & industrial-CRC locator**: AES S-Box / InvSBox / `Te0` / `Rcon`, **SM4** S-Box & `FK`, ChaCha20/Salsa20 (`expand 32-byte k`), SHA-256/SHA-512/MD5 IVs & K/T tables, TEA/XTEA delta (`0x9E3779B9` & `0x61C88647`), Blowfish P-array, CRC-32 IEEE / CRC-32C Castagnoli, and **CRC-16/MODBUS, CCITT, KERMIT** lookup tables.
3. **Ledger, Claim Verifier & Interactive Dossier Upgrade**
   - Expanded mechanical claim verifier from 11 to **13 claim types** with `touches_peripheral` (e.g. `USART1:CR1`) and `has_obfuscated_string`.
   - Upgraded zero-CDN interactive HTML+SVG Dossier (`report.py`) with an inline **SVG MCU Peripheral MMIO Cross-Reference Map**, searchable **Deobfuscation & Crypto-Artifact panel**, and `--ai-pack` exports (`mmio_peripherals.json`, `deobfuscation.json`).

---

## GitHub RE Ecosystem Synthesis (Clean-Room, MIT/Apache-2.0 Inspired)

| Upstream Inspiration | Concept Synthesized in `agent-re-flow v0.4.0` | Module |
| :--- | :--- | :--- |
| **`morluto/rea` (v7.1.0)** | Multi-target RE orchestrator, 20-family searchable bridge, byte/structural `diff` & Evidence boundaries | `rea_bridge.py`, `rea_catalog.py`, `diff_engine.py` |
| **CMSIS-SVD / SVD-Loader / Ghidra ARM** | Zero-dep SVD XML (`derivedFrom`), Thumb-2 `MOVW`/`MOVT` + `LDR [PC]` MMIO & register cross-referencing | `firmware_mmio.py` |
| **Mandiant FLOSS / FindCrypt / CyberChef** | Single/rolling XOR crib unmasker, x86/Thumb stack strings, Base64/Hex/Zlib/Gzip & 39 crypto/CRC tables | `deobfuscate.py`, `strings_crypto.py` |
| **Ghidra / Rizin / Frida / binutils** | Unified token-budgeted read-only decompiler bridge, offline JSON/text parsers & passive Frida templates | `decompiler_bridge.py`, `disasm_bridge.py` |
| **`mandiant/capa` & `Detect-It-Easy`** | Declarative behavioral capability rules (14 families) & compiler/runtime/packer/MCU-SDK fingerprinting | `capabilities.py` |
| **`emirmrkaljevic/usb-rea` & `kaitai-io`** | PCAPNG/USBPcap stripping, 20 checksums (trailing + interior), LOO cross-validated action fits & `.ksy` export | `protocol.py` |
| **`ReFirmLabs/binwalk` v3 & `unblob`** | 26+ signatures with validation guards, S-Record decoding, RTOS fingerprinting & bomb-protected carving | `firmware.py` |
| **`qybaihe/bla`** | Blue-team 0–100 score, defense-score honesty (`score_scope`, coverage gaps, grade cap), dir audit & **SARIF 2.1.0** | `exposure_audit.py` |
| **`2akouwu/reverify` & `Dryxio/reagent`** | **13 mechanical claim checks** (`VERIFIED`/`REFUTED`), inverse round-trip & live subprocess oracle parity | `ledger.py` |
| **`LING71671/open-reverselab` & `IDA-NO-MCP`** | Persistent `.agent-re/` knowledge graph, handoff rollover, `--ai-pack` & zero-CDN interactive HTML+SVG dossier | `ledger.py`, `report.py` |

---

## Why `agent-re-flow` on Top of `morluto/rea`?

| Dimension | Raw `morluto/rea` | `agent-re-flow v0.4.0` |
| :--- | :--- | :--- |
| **MCP Schema Footprint** | ~1.83 MB (`1,874 KB`, 214+ tools every turn) | **10.53 KB (`10,780 B`, 27 curated tools, ~178× smaller)** |
| **Offline Zero-Dep Triage** | Requires Node 22/24/26 + npm runtime | **Pure Python 3.11+ stdlib** (`dependencies = []`) — PE/ELF/Mach-O/WASM/APK/ASAR/PCAPNG/SREC/HEX/UF2 |
| **Stripped MCU MMIO Recovery** | Generic binary extraction | **STM32F1/F4/G4/H7, MSPM0, ESP32/S3 + CMSIS-SVD XML**, Thumb-2 `MOVW`/`MOVT` + `LDR [PC]` + reg offsets |
| **Static Deobfuscation & Crypto** | External plugin dependent | Built-in **single/rolling XOR, x86/Thumb stack strings, Base64/Hex/Zlib/Gzip & 39 crypto/CRC tables** |
| **Decompiler & Dynamic Bridge** | External MCP servers with large schemas | Unified `decompile` / `hook-template` adapter across Ghidra, Rizin, objdump & Frida + offline parsers |
| **Serial / USB / Industrial Protocols** | PCAP endpoint comparison | PCAPNG/USBPcap parsing, 20 CRCs (trailing + interior), LOO labeled-action fits, Python dissector & `.ksy` |
| **Anti-Hallucination & Compaction** | One-shot evidence output | `.agent-re/` knowledge graph, `handoff` rollover snapshot, **13 `verify` claims** & round-trip/oracle `rebuild-check` |
| **Reporting & Blue-Team Audit** | Single-artifact JSON/text | Interactive zero-CDN HTML+SVG dossier (memory, entropy, **MMIO map**, **deobfuscation**, CRC, gauge, KG) + **SARIF 2.1.0** |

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

# 2. Stripped MCU firmware MMIO peripheral & register cross-reference (+ CMSIS-SVD & agent-mcu-flow export)
uv run agent-re firmware-mmio path/to/fw.bin --mcu auto --export-mcu-hints re_hardware_hints.json --workspace .
uv run agent-re firmware-mmio path/to/fw.elf --svd path/to/STM32F407.svd --workspace .

# 3. Lightweight static deobfuscation & crypto-artifact unmasking (XOR, stack strings, Base64/Hex/Zlib/Gzip, 39 crypto tables)
uv run agent-re deobfuscate path/to/target.bin --crib "MOTOR_CFG" --extract-dir ./unmasked --workspace .

# 4. Unified read-only decompiler/disasm query (live or deterministic offline JSON/text fixture)
uv run agent-re decompile path/to/target.elf --action functions --backend auto --max-items 60
uv run agent-re decompile --action pseudocode --offline-input ghidra_export.json --max-lines 120

# 5. Read-only authorized Frida diagnostic / protocol-logging hook template
uv run agent-re hook-template buffer_logger --module kernel32.dll --symbol WriteFile --max-bytes 128 --out trace.js

# 6. Byte-level & structural diff (patch diffing or single-property GUI container diffing)
uv run agent-re diff path/to/before.bin path/to/after.bin

# 7. Desktop PE string xrefs, Win32 .rsrc menu/dialog IDs & unknown container fingerprinting
uv run agent-re pe-xref path/to/app.exe "MAGIC"
uv run agent-re pe-rsrc path/to/res.dll
uv run agent-re container path/to/project.dat

# 8. Embedded MCU firmware (HEX/SREC/UF2/bin) + RTOS hints + safe carving + agent-mcu-flow export
uv run agent-re firmware path/to/fw.srec --carve-dir ./carved --export-mcu-hints re_hardware_hints.json

# 9. Wire / serial / USB / PCAPNG protocol inference + Python dissector & Kaitai Struct (.ksy)
uv run agent-re protocol captures/usb.pcapng --scaffold-out dissector.py --ksy-out proto.ksy

# 10. Blue-team exposure audit (file or release dir) + SARIF 2.1.0 + CI ceiling gate
uv run agent-re exposure path/to/release_dir --sarif-out exposure.sarif --max-exposure 40

# 11. Mechanical claim verification (13 types) & differential rebuild oracle (+ round-trip)
uv run agent-re verify path/to/fw.bin touches_peripheral USART1:CR1 --workspace .
uv run agent-re verify path/to/target.bin has_obfuscated_string "ota.example.invalid" --workspace .
uv run agent-re rebuild-check codec.py encode vectors.json --roundtrip-func decode

# 12. Context-compaction knowledge graph annotations, handoff & zero-CDN HTML+SVG dossier
uv run agent-re annotate path/to/app.exe 0x1000 decrypt_entry --workspace . --note "AES key setup"
uv run agent-re handoff --workspace . --out-md HANDOFF.md
uv run agent-re report path/to/target.bin --out-dir ./re_report --workspace . --ai-pack

# 13. Escalate on demand to morluto/rea (without bloating MCP context)
uv run agent-re rea search firmware
uv run agent-re rea run analyze path/to/target --dry-run
```

---

## MCP Server (27 Curated Low-Token Tools)

```bash
uv run agent-re mcp
uv run agent-re mcp --schema-stats   # 27 tools, 10,780 bytes (10.53 KB)
```

| Category | MCP Tools |
| :--- | :--- |
| **Readiness & Triage** | `doctor`, `triage_artifact`, `inspect_container`, `extract_strings`, `list_symbols`, `disassemble_binary` |
| **Firmware MMIO & Deobfuscation** | `firmware_mmio`, `deobfuscate_artifact` |
| **Unified Decompiler & Dynamic Templates** | `decompile_query`, `generate_hook_template` |
| **Desktop PE Xrefs & Resources** | `pe_string_xrefs`, `extract_pe_resources` |
| **Differential Analysis** | `diff_artifacts` |
| **Firmware, Protocol & Web** | `analyze_firmware`, `infer_protocol`, `analyze_web_electron`, `extract_asar` |
| **REA Base Bridge** | `rea_status`, `rea_search_tools`, `rea_run` |
| **Evidence, Knowledge Graph & Verification** | `evidence_list`, `evidence_record`, `verify_claim`, `verify_rebuild`, `workspace_handoff` |
| **Defense & Reporting** | `audit_exposure`, `generate_report` |

---

## CI Workflow Template

A ready-to-use GitHub Actions workflow template is maintained at [`docs/ci-workflow.yml`](docs/ci-workflow.yml) (running `ruff check`, `pytest -v`, and v0.4.0 CLI/MCP smoke checks on Ubuntu & Windows). To enable GitHub Actions on a fork or repository using a token with `workflow` scope, copy it once to `.github/workflows/ci.yml`.

---

## Authorized Use & Security Boundary

`agent-re-flow` is intended strictly for authorized software interoperability, embedded firmware recovery, security research, CTF education, and defensive hardening of your own releases. Hook templates are strictly passive/read-only diagnostic loggers. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for clean-room attribution.

## License

[MIT](LICENSE) © 2026 Jeason Liu (`linxi27667`)
