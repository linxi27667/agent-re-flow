"""Structured catalog of the morluto/rea v7.1.0 base engine and forked RE ecosystem.

Instead of injecting REA's full 214+ tool / ~1.83 MB JSON schema into every LLM turn,
agent-re-flow exposes a compact searchable index and routes commands on demand.
"""

from __future__ import annotations

from typing import Any

REA_UPSTREAM_REPO = "morluto/rea"
REA_UPSTREAM_VERSION = "7.1.0"
REA_NPM_PACKAGE = "rea-agents"

# Exact 20 official tool family IDs from morluto/rea v7.1.0 (src/contracts/toolFamilyIds.ts)
REA_TOOL_FAMILIES: list[dict[str, Any]] = [
    {
        "id": "direct",
        "domain": "triage",
        "summary": "Direct zero-provider static inspection, format identification, and quick summaries.",
        "sample_commands": ["analyze", "inspect", "capabilities", "providers", "guidance"],
    },
    {
        "id": "enhanced",
        "domain": "native",
        "summary": "Deep analysis orchestration across Ghidra, IDA, Hopper, Kuna, and Cutter.",
        "sample_commands": ["decompile", "function", "instructions", "search", "address-to-file-offset"],
    },
    {
        "id": "native",
        "domain": "native",
        "summary": "Native binary toolchain identification, objdump, GDB, Rizin, and crash analysis.",
        "sample_commands": [
            "identify-native-toolchain",
            "list-objdump-architectures",
            "debug-with-gdb",
            "debug-with-rizin",
            "execute-rizin-command",
        ],
    },
    {
        "id": "artifact",
        "domain": "triage",
        "summary": "Cross-version binary/artifact diffing, exposure auditing, and evidence bundles.",
        "sample_commands": [
            "compare",
            "compare-application-versions",
            "audit-release-exposure",
            "audit-residual-unknowns",
            "inspect-evidence-bundle",
        ],
    },
    {
        "id": "managed",
        "domain": "managed",
        "summary": ".NET / IL / Unity IL2CPP / Python .pyc / Rust / Go / LabVIEW analysis.",
        "sample_commands": [
            "compare-managed-members",
            "import-managed-reconstruction",
            "compare-wasm-interfaces",
        ],
    },
    {
        "id": "firmware",
        "domain": "firmware",
        "summary": "Embedded firmware image unpacking, filesystem extraction, and raw loader prep.",
        "sample_commands": ["extract-firmware", "decode-signal-recording"],
    },
    {
        "id": "uefi",
        "domain": "firmware",
        "summary": "UEFI SPI flash volumes, DXE/PEI drivers, and firmware module extraction.",
        "sample_commands": ["extract-uefi-firmware"],
    },
    {
        "id": "android",
        "domain": "mobile",
        "summary": "Android APK/DEX class & method inspection, JADX bridge, and JNI binding tracing.",
        "sample_commands": [
            "inspect-android-class",
            "inspect-android-method",
            "inspect-android-jni-bindings",
        ],
    },
    {
        "id": "apktool",
        "domain": "mobile",
        "summary": "Android resource decoding, manifest inspection, and smali disassembly.",
        "sample_commands": ["decode-android-resources"],
    },
    {
        "id": "flutter",
        "domain": "mobile",
        "summary": "Flutter AOT snapshot fingerprinting and Dart runtime identification.",
        "sample_commands": ["identify-flutter-build"],
    },
    {
        "id": "frida",
        "domain": "dynamic",
        "summary": "Live process instrumentation, memory inspection, and hook sessions via Frida.",
        "sample_commands": ["frida-session-status", "close-frida-session"],
    },
    {
        "id": "adb",
        "domain": "mobile",
        "summary": "ADB device/package/window/display inspection and bugreport/screen capture.",
        "sample_commands": [
            "inspect-adb-device",
            "inspect-adb-package",
            "capture-adb-screen",
            "collect-adb-bugreport",
        ],
    },
    {
        "id": "jvm",
        "domain": "managed",
        "summary": "Java .jar/.class decompilation and bytecode inspection.",
        "sample_commands": ["decompile-jvm-artifact"],
    },
    {
        "id": "jeb",
        "domain": "mobile",
        "summary": "JEB Pro bridge for obfuscated Android and native reverse engineering.",
        "sample_commands": ["decompile-jeb-item"],
    },
    {
        "id": "pcap",
        "domain": "protocol",
        "summary": "Recorded network packet capture inspection and static-vs-observed endpoint alignment.",
        "sample_commands": ["compare-static-and-observed-endpoints"],
    },
    {
        "id": "browser",
        "domain": "web",
        "summary": "Website behavior capture, web script export, screenshot & network comparison.",
        "sample_commands": [
            "analyze-web-bundle",
            "capture-browser-scenario",
            "export-web-scripts",
            "compare-web-captures",
            "validate-browser-scenario",
        ],
    },
    {
        "id": "electron",
        "domain": "web",
        "summary": "Electron ASAR inspection, active IPC hook boundaries, and desktop scenario capture.",
        "sample_commands": [
            "capture-electron-scenario",
            "capture-desktop-application",
            "inspect-desktop-application-state",
        ],
    },
    {
        "id": "javascript-runtime",
        "domain": "web",
        "summary": "JavaScript application graph analysis, bundle diffing, and export shape parity.",
        "sample_commands": [
            "analyze-javascript-application",
            "compare-javascript-export-shapes",
            "compare-source-to-bundle",
        ],
    },
    {
        "id": "application",
        "domain": "reconstruction",
        "summary": "Reconstruction obligation ledgers, coverage checks, and build environment export.",
        "sample_commands": [
            "build-reconstruction-obligation-ledger",
            "evaluate-reconstruction-coverage",
            "export-build-environment",
        ],
    },
    {
        "id": "session",
        "domain": "session",
        "summary": "Evidence import/export, debugger lifecycle, setup, and doctor diagnostics.",
        "sample_commands": [
            "doctor",
            "setup",
            "evidence-import",
            "evidence-export",
            "guided-workflows",
        ],
    },
]

# Core CLI root commands from morluto/rea v7.1.0 (src/contracts/cliCommandNames.ts)
REA_CORE_COMMANDS: list[str] = [
    "analyze",
    "inspect",
    "decompile",
    "setup",
    "config",
    "doctor",
    "trace",
    "capabilities",
    "providers",
    "guidance",
    "function",
    "instructions",
    "search",
    "list-objdump-architectures",
    "debug-with-gdb",
    "debug-with-rizin",
    "inspect-evidence-bundle",
    "evidence-import",
    "evidence-export",
    "compare",
    "capture-process",
    "capture-desktop-application",
]

# Companion ecosystem repositories (all forked as reference pillars)
ECOSYSTEM_ADAPTERS: list[dict[str, str]] = [
    {"name": "rea", "upstream": "morluto/rea", "role": "Base multi-target RE orchestrator & Evidence contract", "license": "MIT"},
    {"name": "usb-rea", "upstream": "emirmrkaljevic/usb-rea", "role": "USB gadget capture-to-protocol & libusb driver generation", "license": "MIT"},
    {"name": "bla", "upstream": "qybaihe/bla", "role": "Blue-team anti-REA exposure auditing & hardening", "license": "MIT"},
    {"name": "ida-pro-mcp", "upstream": "mrexodia/ida-pro-mcp", "role": "IDA Pro interactive MCP server", "license": "MIT"},
    {"name": "ida-mcp", "upstream": "HexRaysSA/ida-mcp", "role": "Official Hex-Rays IDA MCP server", "license": "MIT"},
    {"name": "GhidraMCP", "upstream": "LaurieWired/GhidraMCP", "role": "Ghidra MCP server bridge", "license": "Apache-2.0"},
    {"name": "ghidra-mcp", "upstream": "bethington/ghidra-mcp", "role": "Ghidra GUI + headless 200+ tool MCP with lazy loading", "license": "Apache-2.0"},
    {"name": "pyghidra-mcp", "upstream": "clearbluejar/pyghidra-mcp", "role": "Python headless CLI Ghidra MCP", "license": "Apache-2.0"},
    {"name": "x64dbg-mcp-server", "upstream": "duty1g/x64dbg-mcp-server", "role": "Windows x64dbg native debugger MCP", "license": "MIT"},
    {"name": "radare2-mcp", "upstream": "radareorg/radare2-mcp", "role": "Official radare2 stdio MCP server", "license": "MIT"},
    {"name": "jadx-ai-mcp", "upstream": "zinja-coder/jadx-ai-mcp", "role": "Android JADX decompiler MCP", "license": "Apache-2.0"},
    {"name": "apktool-mcp-server", "upstream": "zinja-coder/apktool-mcp-server", "role": "Android APKTool MCP server", "license": "Apache-2.0"},
    {"name": "frida-mcp", "upstream": "dnakov/frida-mcp", "role": "Frida dynamic instrumentation MCP", "license": "MIT"},
    {"name": "binwalk", "upstream": "ReFirmLabs/binwalk", "role": "Rust firmware signature scanning & extraction", "license": "MIT"},
    {"name": "open-reverselab", "upstream": "LING71671/open-reverselab", "role": "Red/Blue dual-mode workspace & persistent KB pattern", "license": "Apache-2.0"},
    {"name": "reverify", "upstream": "2akouwu/reverify", "role": "Deterministic claim verification against ground truth", "license": "Reference"},
    {"name": "reagent", "upstream": "Dryxio/reagent", "role": "Differential C/C++ rebuild validation workflow", "license": "Reference"},
]


def search_rea_catalog(query: str = "", domain: str | None = None) -> dict[str, Any]:
    """Search REA's 20 tool families and commands without loading its full 1.83 MB schema."""
    q = query.strip().lower()
    d = domain.strip().lower() if domain else None
    matched: list[dict[str, Any]] = []
    for fam in REA_TOOL_FAMILIES:
        if d and fam["domain"] != d and fam["id"] != d:
            continue
        if q:
            haystack = " ".join(
                [fam["id"], fam["domain"], fam["summary"], *fam["sample_commands"]]
            ).lower()
            if q not in haystack:
                continue
        matched.append(fam)
    return {
        "upstream": f"{REA_UPSTREAM_REPO}@{REA_UPSTREAM_VERSION}",
        "query": query,
        "domain_filter": domain,
        "total_families": len(REA_TOOL_FAMILIES),
        "matched_count": len(matched),
        "families": matched,
        "core_commands": [c for c in REA_CORE_COMMANDS if not q or q in c],
        "note": "Use `agent-re rea run <command> [args...]` or MCP `rea_run` to execute any REA command with automatic Evidence Ledger capture.",
    }
