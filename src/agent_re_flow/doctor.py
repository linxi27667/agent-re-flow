"""Honest multi-engine local environment diagnostic for agent-re-flow.

Never fabricates tool availability; accurately reports which native, firmware, mobile,
web, and REA engines are installed on the current host and provides copyable install hints.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from agent_re_flow import __version__
from agent_re_flow.rea_catalog import REA_NPM_PACKAGE, REA_UPSTREAM_REPO, REA_UPSTREAM_VERSION


def _run_version(cmd: list[str], timeout: float = 4.0) -> str | None:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        out = (proc.stdout or proc.stderr or "").strip()
        if not out:
            return None
        return out.splitlines()[0].strip()[:140]
    except Exception:
        return None


def _probe_binary(
    names: list[str],
    version_args: list[str] | None = None,
    install_hint: str = "",
) -> dict[str, Any]:
    for name in names:
        found = shutil.which(name)
        if found:
            ver = _run_version([found, *(version_args or ["--version"])]) if version_args is not None else None
            return {
                "available": True,
                "executable": found,
                "version": ver,
            }
    return {
        "available": False,
        "executable": None,
        "version": None,
        "install_hint": install_hint,
    }


def detect_local_rea_repo() -> Path | None:
    """Locate a local checkout of morluto/rea (or user's fork) if present."""
    candidates: list[Path] = []
    env_dir = os.environ.get("AGENT_RE_REA_DIR") or os.environ.get("REA_HOME")
    if env_dir:
        candidates.append(Path(env_dir))
    home = Path.home()
    candidates.extend(
        [
            Path(r"C:\LinxiProjects\Others\rea"),
            Path(r"C:\JensonLiu\Project\Gitproject\Others\rea"),
            home / "rea",
            home / "projects" / "rea",
            Path.cwd().parent / "rea",
        ]
    )
    for c in candidates:
        if (c / "package.json").is_file() and (c / "scripts" / "rea.mjs").is_file():
            return c.resolve()
    return None


def run_doctor() -> dict[str, Any]:
    """Probe the REA base engine, local binutils, and external RE frameworks."""
    node = _probe_binary(["node"], ["-v"], "Install Node.js 22/24+ from https://nodejs.org/")
    npx = _probe_binary(["npx", "npx.cmd"], ["-v"], "Bundled with Node.js / npm")
    rea_bin = _probe_binary(
        ["rea", "rea-agents", "rea.cmd", "rea-agents.cmd"],
        ["--version"],
        f"Run `npx -y {REA_NPM_PACKAGE}@latest setup` or `npm i -g {REA_NPM_PACKAGE}`",
    )
    local_rea_repo = detect_local_rea_repo()
    local_rea_built = bool(local_rea_repo and (local_rea_repo / "dist").is_dir())

    engines: dict[str, dict[str, Any]] = {
        "rea_cli": {
            **rea_bin,
            "local_repo": str(local_rea_repo) if local_rea_repo else None,
            "local_repo_built": local_rea_built,
            "npx_available": bool(npx["available"]),
            "upstream": f"{REA_UPSTREAM_REPO}@{REA_UPSTREAM_VERSION}",
        },
        "node": node,
        "objdump": _probe_binary(["objdump"], ["--version"], "Install binutils / LLVM / MSYS2"),
        "readelf": _probe_binary(["readelf"], ["--version"], "Install binutils / MSYS2"),
        "nm": _probe_binary(["nm"], ["--version"], "Install binutils / MSYS2"),
        "strings": _probe_binary(["strings"], ["--version"], "Built-in pure Python fallback always available"),
        "arm_none_eabi_objdump": _probe_binary(
            ["arm-none-eabi-objdump"], ["--version"], "Install Arm GNU Toolchain for Cortex-M disassembly"
        ),
        "ghidra": _probe_binary(
            ["analyzeHeadless", "analyzeHeadless.bat", "ghidraRun", "ghidraRun.bat"],
            None,
            "Download Ghidra from https://github.com/NationalSecurityAgency/ghidra",
        ),
        "ida": _probe_binary(
            ["idat64", "idat", "ida64", "ida"],
            None,
            "Install IDA Pro / IDA Free and add to PATH or configure IDA_PATH",
        ),
        "radare2_or_rizin": _probe_binary(
            ["rizin", "r2", "radare2"],
            ["-v"],
            "Install Rizin (https://rizin.re) or radare2",
        ),
        "frida": _probe_binary(
            ["frida", "frida-ps"], ["--version"], "Run `uv tool install frida-tools`"
        ),
        "jadx": _probe_binary(
            ["jadx", "jadx.bat"], ["--version"], "Install JADX from https://github.com/skylot/jadx"
        ),
        "apktool": _probe_binary(
            ["apktool", "apktool.bat"], ["--version"], "Install apktool for Android resource decoding"
        ),
        "binwalk": _probe_binary(
            ["binwalk"], ["--version"], "Built-in firmware signature scanner always available; install Rust binwalk for extraction"
        ),
        "x64dbg": _probe_binary(
            ["x64dbg", "x32dbg"], None, "Install x64dbg + duty1g/x64dbg-mcp-server on Windows"
        ),
        "tshark": _probe_binary(
            ["tshark"], ["-v"], "Install Wireshark/tshark for deep packet dissection"
        ),
        "usb_rea": _probe_binary(
            ["usb-rea"], ["--help"], "Run `uv tool install usb-rea` for USBPcap/usbmon driver gen"
        ),
        "bla": _probe_binary(
            ["bla", "bla-agents"], ["--version"], "Run `npx -y bla-agents@latest` for active counter-REA hardening"
        ),
    }

    installed_count = sum(1 for v in engines.values() if v.get("available"))
    rea_ready = bool(rea_bin["available"] or local_rea_built or npx["available"])
    binutils_ready = bool(engines["objdump"]["available"] and engines["readelf"]["available"])

    if rea_bin["available"] or local_rea_built:
        readiness_tier = "full_rea_and_builtin"
    elif npx["available"] and binutils_ready:
        readiness_tier = "builtin_plus_binutils_and_npx_rea"
    elif binutils_ready:
        readiness_tier = "builtin_plus_binutils"
    else:
        readiness_tier = "builtin_offline_only"

    return {
        "agent_re_flow_version": __version__,
        "platform": {
            "os": platform.system(),
            "release": platform.release(),
            "arch": platform.machine(),
            "python": sys.version.split()[0],
        },
        "readiness_tier": readiness_tier,
        "builtin_engine_ready": True,
        "rea_base_ready": rea_ready,
        "binutils_ready": binutils_ready,
        "external_engines_available": installed_count,
        "external_engines_total": len(engines),
        "engines": engines,
        "notes": [
            "Zero-dependency builtin parsers (PE/ELF/Mach-O/APK/ASAR/MCU-firmware/Strings/Crypto/Protocol/Exposure/Ledger/Verify) are ALWAYS ready offline.",
            "REA base (`morluto/rea`) powers deep decompilation & dynamic runtime workflows when Node/rea-agents is invoked.",
        ],
    }
