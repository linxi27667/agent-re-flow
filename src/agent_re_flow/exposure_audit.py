"""Blue-team Anti-RE Exposure Auditor (inspired by qybaihe/bla, MIT).

Evaluates how exposed your own shipped binary, Electron app, JS bundle, Android APK,
or embedded firmware image is to automated AI reverse-engineering agents (like REA),
returning a transparent 0-100 exposure score, A-F hardening grade, and concrete fixes.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from agent_re_flow.binary_parser import triage_artifact
from agent_re_flow.firmware import analyze_firmware
from agent_re_flow.strings_crypto import extract_strings_and_iocs
from agent_re_flow.web_electron import analyze_web_or_electron


def _grade_from_exposure(score: int) -> str:
    if score <= 15:
        return "A"
    if score <= 30:
        return "B"
    if score <= 50:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_exposure(path: str | Path) -> dict[str, Any]:
    """Compute a deterministic blue-team RE exposure assessment for an artifact."""
    triage = triage_artifact(path)
    kind = triage["kind"]
    details = triage["details"]
    strings_res = extract_strings_and_iocs(path, min_length=6, max_strings=120, include_crypto=True)

    findings: list[dict[str, Any]] = []
    score = 0

    def _add(severity: str, points: int, code: str, title: str, remediation: str, evidence: Any = None) -> None:
        nonlocal score
        score = min(100, score + points)
        findings.append(
            {
                "severity": severity,
                "points": points,
                "code": code,
                "title": title,
                "remediation": remediation,
                "evidence": evidence,
            }
        )

    # Common secret / endpoint leaks
    if strings_res["ioc_counts"]["secret_hints"] > 0:
        _add(
            "critical",
            30,
            "HARDCODED_SECRET_HINT",
            "Potential hardcoded API key, token, or private key material found in plaintext strings",
            "Remove embedded secrets immediately; load credentials from OS keychain or backend token exchange.",
            strings_res["iocs"]["secret_hints"][:5],
        )

    if strings_res["ioc_counts"]["urls"] >= 3:
        _add(
            "medium",
            10,
            "PLAINTEXT_ENDPOINTS",
            f"Found {strings_res['ioc_counts']['urls']} plaintext HTTP/HTTPS endpoints",
            "Ensure internal/admin endpoints enforce server-side authentication and authorization (CWE-602).",
            strings_res["iocs"]["urls"][:5],
        )

    # Format-specific checks
    if kind == "pe":
        sec = details.get("security", {})
        if details.get("pdb_paths"):
            _add(
                "high",
                18,
                "PE_PDB_PATH_LEAK",
                "Local developer filesystem path leaked via CodeView RSDS PDB record",
                "Strip private PDB paths at link time (/PDBALTPATH:%_PDB% or /DEBUG:NONE for release).",
                details["pdb_paths"],
            )
        if not sec.get("aslr"):
            _add("medium", 12, "PE_NO_ASLR", "ASLR (/DYNAMICBASE) disabled", "Enable /DYNAMICBASE in linker flags.")
        if not sec.get("dep_nx"):
            _add("medium", 12, "PE_NO_DEP", "DEP/NX (/NXCOMPAT) disabled", "Enable /NXCOMPAT in linker flags.")
        if sec.get("has_rwx_section"):
            _add("high", 15, "PE_RWX_SECTION", "Writable + Executable (RWX) section detected", "Split code and writable data into separate RX and RW sections.")
        if sec.get("is_dotnet_clr"):
            _add("medium", 15, "DOTNET_IL_EXPOSED", ".NET CLR metadata allows near-source decompilation (ILSpy/dnSpy)", "Move proprietary logic server-side or compile sensitive modules with NativeAOT.")

    elif kind == "elf":
        sec = details.get("security", {})
        if not sec.get("stripped"):
            _add("high", 20, "ELF_UNSTRIPPED_SYMTAB", "Full .symtab symbol table retained in release binary", "Strip release symbols (`strip --strip-all`) and archive separate debug symbols.")
        if sec.get("has_debug_info"):
            _add("high", 20, "ELF_DWARF_DEBUG_PRESENT", "DWARF .debug_* sections present", "Build release artifacts without shipping embedded DWARF sections.")
        if not sec.get("pie"):
            _add("medium", 10, "ELF_NO_PIE", "Non-PIE executable (fixed load address eases static patching)", "Compile and link with `-fPIE -pie`.")
        if not sec.get("nx"):
            _add("medium", 10, "ELF_NO_NX", "Executable stack (missing non-exec PT_GNU_STACK)", "Link with `-z noexecstack`.")
        if sec.get("relro") != "full":
            _add("low", 6, "ELF_PARTIAL_OR_NO_RELRO", f"RELRO level is {sec.get('relro')}", "Link with `-Wl,-z,relro,-z,now`.")

    elif kind == "asar":
        _add(
            "high",
            22,
            "ELECTRON_ASAR_PLAIN",
            "Electron ASAR archive is trivially extractable without bytecode protection",
            "Enable Electron ASAR integrity fuses, move secrets server-side, or compile sensitive logic to native N-API addons / V8 bytecode.",
            {"file_count": details.get("file_count"), "js_file_count": details.get("js_file_count")},
        )
        if details.get("has_source_maps"):
            _add(
                "critical",
                25,
                "ELECTRON_SOURCEMAPS_SHIPPED",
                "JavaScript .map source maps shipped inside ASAR bundle",
                "Exclude `*.map` from production packaging; upload source maps only to private crash-reporting storage.",
                details.get("source_maps", [])[:5],
            )
        web = analyze_web_or_electron(path)
        ipc_count = sum(len(x.get("electron_ipc_channels", [])) for x in web.get("js_findings", []))
        if ipc_count > 0:
            _add(
                "low",
                8,
                "ELECTRON_IPC_SURFACE",
                f"Detected {ipc_count} named Electron IPC channels in packaged scripts",
                "Validate sender frames and arguments on every ipcMain handler.",
            )

    elif kind == "javascript":
        web = analyze_web_or_electron(path)["analysis"]
        if web.get("source_maps"):
            _add(
                "critical",
                25,
                "JS_SOURCEMAP_REFERENCE",
                "sourceMappingURL directive present in shipped JavaScript",
                "Strip sourceMappingURL comments in production bundler output.",
                web["source_maps"],
            )
        if not web.get("obfuscation_signals"):
            _add(
                "medium",
                15,
                "JS_UNOBFUSCATED",
                "Shipped JS appears un-obfuscated (directly readable by AI RE agents)",
                "Never rely on client JS for security; keep authorization server-side and evaluate Counter-REA hardening (e.g. bla-agents) for IP protection.",
            )

    elif kind == "apk":
        if details.get("dex_files"):
            _add(
                "medium",
                15,
                "APK_DEX_DECOMPILABLE",
                f"APK contains {len(details['dex_files'])} DEX files directly inspectable by JADX/REA",
                "Enable R8 full-mode shrinking/obfuscation and move sensitive validation server-side.",
                details["dex_files"][:5],
            )

    elif kind in ("firmware_bin", "firmware_hex", "firmware_uf2", "raw_binary"):
        fw = analyze_firmware(path)
        if fw["cortex_m_vector_table"].get("detected") and fw["overall_entropy"] < 6.8:
            _add(
                "high",
                22,
                "FIRMWARE_UNENCRYPTED_CORTEX_M",
                "Unencrypted ARM Cortex-M firmware image with exposed vector table & strings",
                "Enable MCU Flash Read-Out Protection (RDP Level 2 / Flash Encryption) and signed OTA encryption.",
                {"reset_handler": fw["cortex_m_vector_table"].get("reset_handler")},
            )
        if any(s["signature"].startswith("PEM_PRIVKEY") or s["signature"] == "PEM_RSA_PRIVKEY" for s in fw["embedded_signatures"]):
            _add(
                "critical",
                35,
                "FIRMWARE_EMBEDDED_PRIVATE_KEY",
                "Plaintext PEM private key embedded in firmware image",
                "Provision device keys in Secure Element / OTP / eFuse; never embed shared private keys in firmware images.",
            )

    return {
        "target": triage["target"],
        "kind": kind,
        "sha256": triage["hashes"]["sha256"],
        "exposure_score": score,
        "hardening_grade": _grade_from_exposure(score),
        "finding_count": len(findings),
        "findings": findings,
        "counter_rea_note": "Defensive audit only (inspired by qybaihe/bla). Pair with server-side CWE-602 enforcement and automated build tests.",
    }
