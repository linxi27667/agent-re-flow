# Desktop Software & Proprietary Container Reverse-Engineering Playbook

This playbook distills battle-tested lessons from turning closed industrial desktop tools (e.g., PLC/HMI editors, Win32/MFC utilities, and proprietary project containers) into deterministic, AI-operable CLI pipelines.

> **Scope & Authorization**: Only for authorized software interoperability, clean-room format/CLI tooling, firmware/protocol diagnostics, and defensive hardening of releases you own. Never bypass licensing/DRM or commit vendor secrets.

---

## 1. The 6-Stage Loop

1. **Stage 0 — Readiness (`agent-re doctor`)**
   Record which real engines are installed. Never invent disassembly or decompiled pseudocode.
2. **Stage 1 — Isolate & Fingerprint (`triage` + `container`)**
   Work exclusively on an isolated copy. Compute SHA-256, magic bytes, Shannon entropy, and block alignment:
   - `0.0–4.5` bits/byte: plaintext, XML/JSON, or zero-padded tables
   - `5.0–6.8`: native machine code
   - `7.2–7.7`: compressed streams or media assets
   - `7.8–8.0` + `(size - hdr) % 16 == 0`: strong indicator of a 16-byte block cipher (e.g., AES-ECB/CBC)
3. **Stage 2 — Zero-Dependency Xrefs & Win32 Resources (`pe-xref` + `pe-rsrc` + `strings`)**
   - Use `agent-re pe-xref <app.exe> "<magic>"` to translate `FileOffset → RVA → VA` and find x86 `PUSH imm32` / `MOV` or x64 RIP-relative `LEA` sites plus nearby `CALL rel32` targets.
   - Use `agent-re pe-rsrc <res.dll>` to extract `RT_MENU (4)` command IDs for `WM_COMMAND (0x0111)` automation, `RT_DIALOG (5)` confirmation button IDs (e.g., `IDOK=1`), and `RT_STRING (6)` entries.
   - **Never hardcode derived vendor keys or passwords**: implement runtime dynamic derivation against the user's locally installed authorized binary and add a unit test that scans the repo for secret leakage.
4. **Stage 3 — Single-Property Differential Analysis (Schema Recovery)**
   Unpack baseline `A/`, change **exactly one** property in the vendor GUI, save and unpack `B/`, and diff `A` vs `B`. This is 10× faster and far more reliable than decompiling an entire XML/binary serializer.
5. **Stage 4 — Escalate Only When Needed (`agent-re rea search` → `rea run`)**
   Pull in `morluto/rea` (Ghidra/IDA/JADX/Frida/GDB) only when static zero-dependency signals cannot resolve an algorithm or runtime behavior.
6. **Stage 5 — Mechanical & Runtime Oracle Verification**
   - Container round-trip: `unpack → pack → unpack` matches cleanly.
   - Binary artifacts: check ELF `e_machine` (e.g., ARM=`40`), exported entry symbols, and watch out for **UTF-16LE** embedded strings inside compiled packs.
   - GUI/Simulator oracle: compile exit code `0` ≠ visually correct rendering. Capture real runtime screenshots (`HWND_TOPMOST`, foreground click, `mean_diff_vs_prev` transition check, unique SHA-256 per screen) and inspect visually.

---

## 2. High-Value Operational Gotchas

- **Stop-loss against hex-dump loops**: When inspecting helper CLI tools (unpackers, downloaders), check `argc`/`argv` validation near entry and move on. Do not burn hundreds of steps dumping raw bytes.
- **UIPI & `RunAsInvoker`**: If a desktop editor requests admin elevation, `PostMessageW(WM_COMMAND, ...)` from a normal script is silently blocked by Windows UIPI. Launch isolated child instances with `__COMPAT_LAYER=RunAsInvoker` and terminate **only** the PIDs you spawned.
- **Legacy `gb2312` XML headers**: Python's `ElementTree` rejects multi-byte `gb2312` declarations. Decode bytes with `gb18030` and rewrite the XML header encoding attribute to `utf-8` before parsing.
- **Headless DOM layout timing**: When generating native HMI/UI coordinates from HTML via `--dump-dom`, always set explicit `width`/`height` + `flex-shrink: 0` on `<img>` tags and emit layout JSON inside `window.addEventListener("load", ...)`. Measuring before image decode silently reports `0px` widths and shifts sibling widgets.
- **Rendering semantics vs syntax**: Always verify hex vs decimal color order (e.g., `BBGGRR` hex without `0x`), alignment flags that enable zero-padding, lamp default modes, and access-control flags on navigation buttons in the real target simulator.
