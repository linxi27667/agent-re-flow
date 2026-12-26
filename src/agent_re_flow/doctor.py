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


def _shallow_search_dirs() -> list[Path]:
    """Return bounded, shallow standard install directories for Windows/Unix RE tools."""
    dirs: list[Path] = []
    if platform.system() == "Windows":
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            p = Path(local_app) / "Programs"
            if p.is_dir():
                dirs.append(p)
        for cand in (
            Path(r"C:\Program Files\Wireshark"),
            Path(r"C:\Program Files\Ghidra"),
            Path(r"C:\Program Files\Arm GNU Toolchain"),
            Path(r"C:\Program Files (x86)\Arm GNU Toolchain"),
            Path(r"C:\ST"),
        ):
            if cand.is_dir():
                dirs.append(cand)
        user_local = Path.home() / ".local" / "bin"
        if user_local.is_dir():
            dirs.append(user_local)
    else:
        for cand in (Path.home() / ".local" / "bin", Path("/opt/homebrew/bin"), Path("/usr/local/bin")):
            if cand.is_dir():
                dirs.append(cand)
    return dirs


def _probe_binary(
    names: list[str],
    version_args: list[str] | None = None,
    install_hint: str = "",
    extra_search_dirs: list[Path] | None = None,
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

    if extra_search_dirs:
        exe_suffixes = ("", ".exe", ".bat", ".cmd") if platform.system() == "Windows" else ("",)
        for base in extra_search_dirs:
            if not base.is_dir():
                continue
            for name in names:
                for suf in exe_suffixes:
                    fname = name if name.lower().endswith((".exe", ".bat", ".cmd")) else f"{name}{suf}"
                    direct = base / fname
                    if direct.is_file():
                        ver = _run_version([str(direct), *(version_args or ["--version"])]) if version_args is not None else None
                        return {
                            "available": True,
                            "executable": str(direct),
                            "version": ver,
                        }
                # Check one level deep (e.g. C:\ST\STM32CubeCLT_*\...)
                try:
                    for sub in base.iterdir():
                        if not sub.is_dir():
                            continue
                        for sub_cand in (sub / name, sub / "bin" / name, sub / "GNU-tools-for-STM32" / "bin" / name):
                            for suf in exe_suffixes:
                                p = sub_cand if sub_cand.name.lower().endswith((".exe", ".bat", ".cmd")) else Path(f"{sub_cand}{suf}")
                                if p.is_file():
                                    ver = _run_version([str(p), *(version_args or ["--version"])]) if version_args is not None else None
                                    return {
                                        "available": True,
                                        "executable": str(p),
                                        "version": ver,
                                    }
                except OSError:
                    continue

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
    extra_dirs = _shallow_search_dirs()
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
            ["arm-none-eabi-objdump"],
            ["--version"],
            "Install Arm GNU Toolchain for Cortex-M disassembly",
            extra_search_dirs=extra_dirs,
        ),
        "ghidra": _probe_binary(
            ["analyzeHeadless", "analyzeHeadless.bat", "ghidraRun", "ghidraRun.bat"],
            None,
            "Download Ghidra from https://github.com/NationalSecurityAgency/ghidra",
            extra_search_dirs=extra_dirs,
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
            extra_search_dirs=extra_dirs,
        ),
        "frida": _probe_binary(
            ["frida", "frida-ps"],
            ["--version"],
            "Run `uv tool install frida-tools`",
            extra_search_dirs=extra_dirs,
        ),
        "jadx": _probe_binary(
            ["jadx", "jadx.bat"],
            ["--version"],
            "Install JADX from https://github.com/skylot/jadx",
            extra_search_dirs=extra_dirs,
        ),
        "apktool": _probe_binary(
            ["apktool", "apktool.bat"],
            ["--version"],
            "Install apktool for Android resource decoding",
            extra_search_dirs=extra_dirs,
        ),
        "binwalk": _probe_binary(
            ["binwalk"],
            ["--version"],
            "Built-in firmware signature scanner/carver always available; install Rust binwalk for full extraction",
            extra_search_dirs=extra_dirs,
        ),
        "x64dbg": _probe_binary(
            ["x64dbg", "x32dbg"],
            None,
            "Install x64dbg + duty1g/x64dbg-mcp-server on Windows",
            extra_search_dirs=extra_dirs,
        ),
        "tshark": _probe_binary(
            ["tshark"],
            ["-v"],
            "Install Wireshark/tshark for deep packet dissection",
            extra_search_dirs=extra_dirs,
        ),
        "usb_rea": _probe_binary(
            ["usb-rea"],
            ["--help"],
            "Run `uv tool install usb-rea` for USBPcap/usbmon driver gen",
            extra_search_dirs=extra_dirs,
        ),
        "bla": _probe_binary(
            ["bla", "bla-agents"],
            ["--version"],
            "Run `npx -y bla-agents@latest` for active counter-REA hardening",
            extra_search_dirs=extra_dirs,
        ),
        "capa": _probe_binary(
            ["capa"],
            ["--version"],
            "Built-in capa-style rule engine always available; optionally install mandiant/capa",
            extra_search_dirs=extra_dirs,
        ),
        "diec": _probe_binary(
            ["diec"],
            ["--version"],
            "Built-in toolchain/packer fingerprinter always available; optionally install Detect-It-Easy CLI",
            extra_search_dirs=extra_dirs,
        ),
        "unblob": _probe_binary(
            ["unblob"],
            ["--version"],
            "Optional recursive firmware extractor (onekey-sec/unblob)",
            extra_search_dirs=extra_dirs,
        ),
        "ksc": _probe_binary(
            ["kaitai-struct-compiler", "ksc"],
            ["--version"],
            "Built-in .ksy exporter always available; optionally install Kaitai Struct compiler",
            extra_search_dirs=extra_dirs,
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
            "Zero-dependency builtin parsers (PE/ELF/Mach-O/WASM/APK/ASAR/PCAPNG/MCU-firmware/Capabilities/Diff/Strings/Crypto/Protocol/Exposure/Ledger/Verify) are ALWAYS ready offline.",
            "REA base (`morluto/rea`) powers deep decompilation & dynamic runtime workflows when Node/rea-agents is invoked.",
        ],
    }
