# agent-re-flow

**AI-Native Reverse Engineering CLI & Low-Token MCP Platform — Built on [`morluto/rea`](https://github.com/morluto/rea)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab.svg)](pyproject.toml)
[![Base Engine: REA v7.1.0](https://img.shields.io/badge/Base%20Engine-morluto%2Frea%20v7.1.0-f59e0b.svg)](https://github.com/morluto/rea)
[![Zero Runtime Deps](https://img.shields.io/badge/Runtime%20Deps-Zero%20(Stdlib)-10b981.svg)](pyproject.toml)
[![MCP Tools: 21](https://img.shields.io/badge/MCP-21%20Curated%20Tools%20(8.05KB)-6366f1.svg)](#mcp-server-21-curated-low-token-tools)

> **Built on REA, hardened for real-world embedded, native, protocol, web/Electron, and defensive workflows.**  
> `agent-re-flow` wraps **`morluto/rea`**'s 20 tool families & 214+ deep-analysis commands behind an **8.05 KB progressive-disclosure MCP shell (~233× smaller than raw REA's 1.83 MB schema)**, adds **zero-dependency offline deterministic engines** (PE/ELF/Mach-O/APK/ASAR, PE32/PE32+ string xrefs & Win32 `.rsrc` menus/dialogs, container entropy/alignment fingerprinting, ARM Cortex-M & ESP-IDF firmware, serial/USB/Modbus protocol & CRC inference, blue-team anti-RE exposure auditing), and enforces an **evidence-first claim & differential rebuild verification loop**. See [docs/DESKTOP_AND_CONTAINER_RE_PLAYBOOK.md](docs/DESKTOP_AND_CONTAINER_RE_PLAYBOOK.md).

---

## Architecture

```mermaid
flowchart TB
    AGENT["AI Coding Agent<br/>(Claude Code / Cursor / Codex / Antigravity)"]
    MCP["agent-re-flow CLI & Stdio MCP<br/>21 Curated Tools (8.05 KB Schema)"]

    subgraph BUILTIN["Zero-Dependency Deterministic Core (Always Ready Offline)"]
        TRI["Binary & Container Triage<br/>PE32+ · ELF · Mach-O · APK · ASAR · PCAP"]
        FW["Embedded MCU Firmware Engine<br/>Cortex-M Vectors · ESP-IDF · HEX/UF2 · Entropy · MMIO"]
        STR["Strings, IOCs &amp; Crypto Scanner<br/>ASCII/UTF-16LE · AES · SHA256 · CRC32 · ChaCha20 · TEA"]
        PROTO["Wire / USB / Industrial Protocol<br/>Field Roles · 11 CRC/Checksum Matchers · Dissector Gen"]
        WEB["Web &amp; Electron ASAR Engine<br/>ASAR Unpack · Routes · IPC · Source Maps · De-escape"]
        BLUE["Blue-Team Exposure Auditor<br/>0–100 Score · A–F Grade · CWE-602 / Hardening Fixes"]
    end

    subgraph VERIFY["Evidence-First Verification &amp; Delivery"]
        LEDGER[".agent-re/ Evidence Ledger<br/>SHA-256 Chain · verify_claim · verify_rebuild"]
        REP["Zero-CDN HTML+SVG &amp; Markdown Report"]
    end

    subgraph BASE["REA Base Engine &amp; Companion Bridges"]
        REA["morluto/rea v7.1.0 Bridge<br/>20 Tool Families · 214+ Commands · Progressive Search"]
        BIN["Local Binutils<br/>objdump · readelf · nm · arm-none-eabi"]
        EXT["External RE Backends (via REA / MCP)<br/>Ghidra · IDA · Rizin · Frida · JADX · x64dbg"]
    end

    AGENT <-->|"CLI / JSON-RPC 2.0 Stdio"| MCP
    MCP --> BUILTIN
    MCP --> VERIFY
    MCP --> BASE
    FW -->|"re_hardware_hints.json"| SUITE["agent-mcu-flow / agent-eda-flow"]
    REA --> EXT
```

---

## Why `agent-re-flow` on Top of `morluto/rea`?

| Dimension | Raw `morluto/rea` | `agent-re-flow` (Built on REA) |
| :--- | :--- | :--- |
| **MCP Schema Footprint** | ~1.83 MB (214+ tools injected every turn) | **7.01 KB (`7,176 B`)** (18 curated tools + `rea_search_tools` / `rea_run` on demand) |
| **Offline Zero-Dep Triage** | Requires Node 22/24/26 + npm runtime | **Pure Python 3.11+ stdlib** — instant PE/ELF/APK/ASAR/JS/Firmware/Protocol analysis |
| **Embedded MCU Firmware** | Generic firmware extraction | **First-class ARM Cortex-M vector tables, ESP-IDF headers/partitions, Intel HEX/UF2, MMIO hints & `agent-mcu-flow` export** |
| **Serial / USB / Industrial Protocols** | PCAP endpoint comparison | **Automatic preamble, counter, length & 11-algorithm CRC/checksum inference + runnable Python dissector scaffold** |
| **Hallucination Prevention** | Evidence per one-shot run | **Persistent `.agent-re/` Evidence Ledger + `verify_claim` (`VERIFIED`/`REFUTED`) + `verify_rebuild` differential oracle** |
| **Defensive Blue-Team Audit** | Release exposure check | **0–100 Anti-RE Exposure Score, A–F Grade & remediation checklist (inspired by `qybaihe/bla`)** |

---

## Quick Start

```bash
# Install with uv (zero mandatory third-party runtime dependencies)
uv sync --extra dev

# 1. Honest environment probe (REA, Node, binutils, Ghidra, IDA, Rizin, Frida, JADX, x64dbg, binwalk)
uv run agent-re doctor

# 2. Universal static triage + persistent Evidence Ledger capture
uv run agent-re triage path/to/target.exe --workspace .

# 3. Strings, IOCs & cryptographic S-box/constant scan
uv run agent-re strings path/to/target.exe

# 4. Embedded MCU firmware analysis (Cortex-M / ESP-IDF / Intel HEX / UF2) + agent-mcu-flow hints
uv run agent-re firmware path/to/firmware.hex --export-mcu-hints re_hardware_hints.json

# 5. Wire / serial / USB / Modbus protocol inference + Python dissector generation
uv run agent-re protocol captures/frames.txt --scaffold-out dissector.py

# 6. Electron ASAR & JS bundle inspection
uv run agent-re web path/to/app.asar --extract-dir unpacked_app/

# 7. Blue-team anti-RE exposure audit (0-100 score & A-F grade)
uv run agent-re exposure path/to/release_artifact

# 8. Progressive REA base engine search & execution
uv run agent-re rea status
uv run agent-re rea search firmware
uv run agent-re rea run analyze path/to/target --dry-run

# 9. Mechanical claim verification & differential rebuild oracle
uv run agent-re verify path/to/target.exe has_crypto AES_SBOX --workspace .
uv run agent-re rebuild-check rebuilt_algo.py compute_crc vectors.json

# 10. Generate zero-CDN offline HTML+SVG & Markdown dossier
uv run agent-re report path/to/target.bin --out-dir ./re_report
```

---

## MCP Server (21 Curated Low-Token Tools)

Start via stdio JSON-RPC 2.0:

```bash
uv run agent-re mcp
```

Check exact schema footprint:

```bash
uv run agent-re mcp --schema-stats
```

| Category | MCP Tools |
| :--- | :--- |
| **Readiness & Triage** | `doctor`, `triage_artifact`, `inspect_container`, `extract_strings`, `list_symbols`, `disassemble_binary` |
| **Desktop PE Xrefs & Resources** | `pe_string_xrefs`, `extract_pe_resources` |
| **Firmware & Protocol** | `analyze_firmware`, `infer_protocol` |
| **Web & Electron** | `analyze_web_electron`, `extract_asar` |
| **REA Base Bridge** | `rea_status`, `rea_search_tools`, `rea_run` |
| **Evidence & Verification** | `evidence_list`, `evidence_record`, `verify_claim`, `verify_rebuild` |
| **Defense & Reporting** | `audit_exposure`, `generate_report` |

---

## Authorized Use & Security Boundary

`agent-re-flow` is intended strictly for authorized software interoperability, embedded firmware recovery, malware/security research, CTF education, and defensive hardening of your own releases. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for upstream MIT/Apache-2.0 credits and clean-room boundaries.

## License

[MIT](LICENSE) © 2026 Jeason Liu (`linxi27667`)
