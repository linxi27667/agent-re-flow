"""Blue-team Anti-RE Exposure Auditor (inspired by qybaihe/bla, MIT).

Evaluates how exposed your own shipped binary, Electron app, JS bundle, WebAssembly module,
Android APK, embedded firmware image, or release directory is to automated AI reverse-engineering
agents (like REA). Includes defense-score honesty, known coverage gaps, and SARIF 2.1.0 export.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent_re_flow import __version__
from agent_re_flow.binary_parser import triage_artifact
from agent_re_flow.firmware import analyze_firmware
from agent_re_flow.strings_crypto import extract_strings_and_iocs
from agent_re_flow.web_electron import analyze_web_or_electron

SCORE_SCOPE = (
    "Static deterministic exposure indicators only; NOT a cryptographic preimage "
    "or runtime anti-tamper guarantee."
)

_SKIP_DIR_NAMES = {".git", "node_modules", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"}
_SIDECAR_SUFFIXES = {".pdb", ".map", ".pem", ".key"}
_AUDIT_EXTS = {
    ".exe", ".dll", ".sys", ".so", ".elf", ".dylib", ".wasm",
    ".asar", ".apk", ".jar", ".js", ".mjs", ".cjs",
    ".bin", ".fw", ".hex", ".uf2", ".srec", ".s19", ".mot",
}


def _grade_from_exposure(score: int, *, has_critical: bool = False) -> str:
    if score <= 15:
        grade = "A"
    elif score <= 30:
        grade = "B"
    elif score <= 50:
        grade = "C"
    elif score <= 70:
        grade = "D"
    else:
        grade = "F"
    # Soft grade ceiling: any critical exposure caps the grade at C or worse
    if has_critical and grade in ("A", "B"):
        return "C"
    return grade


def _coverage_gaps_for_kind(kind: str) -> list[str]:
    gaps = [
        "static-pass-only-no-dynamic-frida-probe",
        "server-side-cwe-602-unverified",
    ]
    if kind in ("pe", "elf", "macho", "raw_binary"):
        gaps.append("runtime-packing-or-loader-unverified")
    if kind in ("asar", "javascript", "wasm"):
        gaps.append("browser-or-electron-runtime-ipc-unexercised")
    if kind in ("firmware_bin", "firmware_hex", "firmware_srec", "firmware_uf2"):
        gaps.append("mcu-flash-rdp-and-efuse-hardware-state-unverified")
    if kind == "release_directory":
        gaps.append("directory-scan-bounded-to-200-files-and-25-audited-artifacts")
    return gaps


def export_exposure_sarif(audit_result: dict[str, Any], out_path: str | Path) -> str:
    """Export an exposure audit dict to SARIF 2.1.0 JSON for CI/GitHub Code Scanning."""
    out_p = Path(out_path).resolve()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    target_uri = Path(str(audit_result.get("target", "artifact"))).name

    level_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
    }

    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in audit_result.get("findings", []):
        code = str(f.get("code", "RE_EXPOSURE"))
        sev = str(f.get("severity", "medium")).lower()
        lvl = level_map.get(sev, "warning")
        title = str(f.get("title", code))
        rem = str(f.get("remediation", ""))
        if code not in rules_seen:
            rules_seen[code] = {
                "id": code,
                "name": code,
                "shortDescription": {"text": title},
                "help": {"text": rem},
                "defaultConfiguration": {"level": lvl},
            }
        results.append(
            {
                "ruleId": code,
                "level": lvl,
                "message": {"text": f"{title} Remediation: {rem}" if rem else title},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": target_uri},
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-re-flow",
                        "fullName": "agent-re-flow Blue-Team Anti-RE Exposure Auditor",
                        "version": __version__,
                        "informationUri": "https://github.com/linxi27667/agent-re-flow",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    out_p.write_text(json.dumps(sarif, indent=2, ensure_ascii=False), encoding="utf-8")
    return str(out_p)


def _audit_directory(dir_path: Path) -> dict[str, Any]:
    """Audit a shipped release directory for sidecar leaks and exposed binary/script artifacts."""
    scanned_files = 0
    sidecar_leaks: list[str] = []
    candidate_artifacts: list[Path] = []

    for f in sorted(dir_path.rglob("*")):
        if any(part in _SKIP_DIR_NAMES for part in f.parts):
            continue
        if not f.is_file():
            continue
        scanned_files += 1
        if scanned_files > 200:
            break
        rel = str(f.relative_to(dir_path))
        if f.name == ".env" or f.name.startswith(".env.") or f.suffix.lower() in _SIDECAR_SUFFIXES:
            sidecar_leaks.append(rel)
        if f.suffix.lower() in _AUDIT_EXTS and len(candidate_artifacts) < 25:
            candidate_artifacts.append(f)

    score = 0
    findings: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    def _add(severity: str, points: int, code: str, title: str, remediation: str, evidence: Any = None, rel: str = "") -> None:
        nonlocal score
        dedup_key = (code, rel)
        if dedup_key in seen_keys:
            return
        seen_keys.add(dedup_key)
        score = min(100, score + points)
        findings.append(
            {
                "severity": severity,
                "points": points,
                "code": code,
                "title": f"[{rel}] {title}" if rel else title,
                "remediation": remediation,
                "evidence": evidence,
            }
        )

    if sidecar_leaks:
        crit_sidecars = [s for s in sidecar_leaks if s.endswith((".env", ".pem", ".key")) or "/.env" in s]
        if crit_sidecars:
            _add(
                "critical",
                30,
                "RELEASE_SECRET_SIDECAR",
                "Sensitive environment or private key sidecar shipped in release directory",
                "Exclude .env, *.pem, and *.key files from release packaging immediately.",
                crit_sidecars[:10],
            )
        dbg_sidecars = [s for s in sidecar_leaks if s.endswith((".pdb", ".map"))]
        if dbg_sidecars:
            _add(
                "high",
                20,
                "RELEASE_DEBUG_SIDECAR",
                "Debug symbol (.pdb) or JS source map (.map) sidecars shipped in release directory",
                "Strip *.pdb and *.map from shipped release folders; archive privately for symbolication.",
                dbg_sidecars[:10],
            )

    audited_count = 0
    for art in candidate_artifacts:
        rel = str(art.relative_to(dir_path))
        try:
            sub = _audit_single_file(art)
        except Exception:
            continue
        audited_count += 1
        for sf in sub["findings"]:
            _add(sf["severity"], sf["points"], sf["code"], sf["title"], sf["remediation"], sf.get("evidence"), rel=rel)

    has_critical = any(f["severity"] == "critical" for f in findings)
    return {
        "target": str(dir_path),
        "kind": "release_directory",
        "sha256": "",
        "scanned_files": min(scanned_files, 200),
        "audited_artifacts": audited_count,
        "sidecar_leaks": sidecar_leaks,
        "exposure_score": score,
        "hardening_grade": _grade_from_exposure(score, has_critical=has_critical),
        "score_scope": SCORE_SCOPE,
        "known_coverage_gaps": _coverage_gaps_for_kind("release_directory"),
        "finding_count": len(findings),
        "findings": findings,
        "counter_rea_note": "Defensive audit only (inspired by qybaihe/bla). Pair with server-side CWE-602 enforcement and automated build tests.",
    }


def _audit_single_file(path: Path) -> dict[str, Any]:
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
        if not sec.get("cfg"):
            _add("low", 5, "PE_NO_CFG", "Control Flow Guard (/guard:cf) disabled", "Compile and link with /guard:cf.")
        if details.get("format") == "PE32+" and not sec.get("high_entropy_va"):
            _add("low", 4, "PE_NO_HIGH_ENTROPY_VA", "64-bit High-Entropy ASLR (/HIGHENTROPYVA) disabled", "Enable /HIGHENTROPYVA for PE32+ release builds.")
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
        if not sec.get("stack_canary"):
            _add("medium", 10, "ELF_NO_STACK_CANARY", "Stack canary symbol not detected", "Compile release C/C++ code with `-fstack-protector-strong`.")
        if sec.get("relro") != "full":
            _add("low", 6, "ELF_PARTIAL_OR_NO_RELRO", f"RELRO level is {sec.get('relro')}", "Link with `-Wl,-z,relro,-z,now`.")

    elif kind == "macho":
        sec = details.get("security", {})
        if not sec.get("pie", True):
            _add("medium", 10, "MACHO_NO_PIE", "Mach-O PIE flag disabled", "Link with `-Wl,-pie`.")

    elif kind == "wasm":
        if details.get("source_mapping_url"):
            _add(
                "critical",
                25,
                "WASM_SOURCEMAP_REFERENCE",
                "sourceMappingURL custom section shipped in WebAssembly binary",
                "Strip sourceMappingURL custom sections from production WASM builds.",
                details.get("source_mapping_url"),
            )
        if details.get("has_debug_sections"):
            _add(
                "high",
                18,
                "WASM_DWARF_DEBUG_PRESENT",
                "DWARF .debug_* custom sections embedded in WebAssembly binary",
                "Run `wasm-strip` on release WASM modules before shipping.",
                [s for s in details.get("custom_sections", []) if str(s).startswith(".debug_")][:8],
            )
        if details.get("has_name_section"):
            _add(
                "medium",
                12,
                "WASM_DEBUG_NAME_SECTION",
                "WebAssembly `name` custom section exposes internal function/local names",
                "Strip the `name` section with `wasm-strip` or linker strip flags in release builds.",
            )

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

    elif kind in ("firmware_bin", "firmware_hex", "firmware_srec", "firmware_uf2", "raw_binary"):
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
        if any(
            s["signature"].startswith("PEM_PRIVKEY")
            or s["signature"] in ("PEM_RSA_PRIVKEY", "OPENSSH_PRIVKEY")
            for s in fw["embedded_signatures"]
        ):
            _add(
                "critical",
                35,
                "FIRMWARE_EMBEDDED_PRIVATE_KEY",
                "Plaintext private key embedded in firmware image",
                "Provision device keys in Secure Element / OTP / eFuse; never embed shared private keys in firmware images.",
            )

    has_critical = any(f["severity"] == "critical" for f in findings)
    return {
        "target": triage["target"],
        "kind": kind,
        "sha256": triage["hashes"]["sha256"],
        "exposure_score": score,
        "hardening_grade": _grade_from_exposure(score, has_critical=has_critical),
        "score_scope": SCORE_SCOPE,
        "known_coverage_gaps": _coverage_gaps_for_kind(kind),
        "finding_count": len(findings),
        "findings": findings,
        "counter_rea_note": "Defensive audit only (inspired by qybaihe/bla). Pair with server-side CWE-602 enforcement and automated build tests.",
    }


def audit_exposure(path: str | Path, *, sarif_out: str | Path | None = None) -> dict[str, Any]:
    """Compute a deterministic blue-team RE exposure assessment for a file or release directory."""
    p = Path(path).resolve()
    if p.is_dir():
        result = _audit_directory(p)
    else:
        result = _audit_single_file(p)
    if sarif_out is not None:
        result["sarif_report"] = export_exposure_sarif(result, sarif_out)
    return result
