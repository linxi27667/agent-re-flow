# agent-re-flow — Agent Operating Contract

> Built on `morluto/rea` (REA: Reverse Engineer Anything) + zero-dependency deterministic analyzers.
> Authorized interoperability, security research, firmware recovery, and defensive hardening ONLY.

## Core Iron Rules

1. **Evidence First, Zero Hallucination**: Every factual claim about a binary, firmware, protocol, or app MUST cite deterministic tool output (`triage`, `strings`, `firmware`, `disasm`, `protocol`, or `rea_run`) and be verified with `verify_claim` / `verify_rebuild` whenever possible. Explicitly state **Unknowns & Boundaries**.
2. **Low-Token Progressive Disclosure**:
   - Start with `doctor` → `triage` → domain-specific zero-dep tool (`firmware` / `firmware-mmio` / `deobfuscate` / `web` / `protocol` / `strings` / `disasm` / `exposure`).
   - Only escalate to `morluto/rea` (`rea_search_tools` → `rea_run`) when deep decompilation (Ghidra/IDA/Hopper/JADX) or dynamic runtime tracing (Frida/GDB/Rizin/Browser/Electron) is genuinely required.
3. **Never Fabricate Backend Availability**: Always trust `doctor` output. Never invent disassembly, decompiled pseudocode, or CRC formulas without executing deterministic checks.
4. **Authorized & Defensive Boundaries**: Analyze only targets you own or are explicitly authorized to inspect. Use `exposure` (`audit_exposure`) to harden your own releases against CWE-602 and automated AI RE.
5. **Cross-Suite Handoff**:
   - MCU firmware analysis → `agent-re firmware-mmio <fw> --svd <chip.svd> --export-mcu-hints re_hardware_hints.json` → feed into `agent-mcu-flow` / `agent-eda-flow`.
   - Investigation deliverables → `agent-re report <target> --out-dir <out> --workspace <case> --ai-pack` (zero-CDN offline HTML+SVG + Markdown + JSON evidence bundle).
