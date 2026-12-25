"""Unified native symbol & disassembly bridge (binutils + REA/Ghidra/IDA/radare2 routing).

Runs real local `objdump`, `readelf`, `nm`, or `arm-none-eabi-objdump` when installed,
and reports exact `backend_used` provenance with zero fabricated disassembly.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any


def _run_tool(argv: list[str], timeout: float = 30.0) -> tuple[int, str, str]:
    proc = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def list_native_symbols(path: str | Path, *, max_symbols: int = 200, filter_text: str | None = None) -> dict[str, Any]:
    """List symbols from an ELF/PE/object file using real `nm` or `objdump -t`."""
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Binary not found: {p}")

    nm = shutil.which("nm")
    objdump = shutil.which("objdump")
    flt = filter_text.lower() if filter_text else None

    if nm:
        rc, out, err = _run_tool([nm, "-C", "--defined-only", str(p)])
        if rc != 0:
            rc, out, err = _run_tool([nm, "-D", str(p)])
        if rc == 0 and out.strip():
            syms = []
            for line in out.splitlines():
                parts = line.strip().split(None, 2)
                if len(parts) == 3:
                    addr, stype, name = parts
                elif len(parts) == 2:
                    addr, stype, name = "", parts[0], parts[1]
                else:
                    continue
                if flt and flt not in name.lower():
                    continue
                syms.append({"address": addr, "type": stype, "name": name})
            return {
                "target": str(p),
                "backend_used": "nm",
                "total_matched": len(syms),
                "symbols": syms[:max_symbols],
            }

    if objdump:
        rc, out, err = _run_tool([objdump, "-t", str(p)])
        if rc == 0 and out.strip():
            lines = [ln.strip() for ln in out.splitlines() if ln.strip() and (not flt or flt in ln.lower())]
            return {
                "target": str(p),
                "backend_used": "objdump",
                "total_matched": len(lines),
                "raw_symbol_lines": lines[:max_symbols],
            }

    return {
        "target": str(p),
        "backend_used": "none",
        "total_matched": 0,
        "symbols": [],
        "note": "No local `nm`/`objdump` available or binary is stripped. Escalate to `agent-re rea run function <target>` or Ghidra/IDA.",
    }


def disassemble_binary(
    path: str | Path,
    *,
    symbol: str | None = None,
    start_address: str | None = None,
    stop_address: str | None = None,
    arch: str | None = None,
    max_lines: int = 160,
) -> dict[str, Any]:
    """Disassemble a binary or specific symbol/address window via local binutils."""
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Binary not found: {p}")

    use_arm = bool(arch and any(k in arch.lower() for k in ("arm", "thumb", "cortex")))
    tool = shutil.which("arm-none-eabi-objdump") if use_arm else None
    if not tool:
        tool = shutil.which("objdump")

    if not tool:
        return {
            "ok": False,
            "target": str(p),
            "backend_used": "none",
            "error": "objdump is not installed. Run `agent-re rea run decompile <target>` or install GNU binutils.",
        }

    argv = [tool, "-d", "-C"]
    if not use_arm:
        argv.extend(["-M", "intel"])
    if symbol:
        argv.append(f"--disassemble={symbol}")
    if start_address:
        argv.append(f"--start-address={start_address}")
    if stop_address:
        argv.append(f"--stop-address={stop_address}")
    argv.append(str(p))

    rc, out, err = _run_tool(argv, timeout=45.0)
    # Fallback without -M intel for non-x86 targets on generic objdump
    if rc != 0 and "-M" in argv:
        argv = [a for a in argv if a not in ("-M", "intel")]
        rc, out, err = _run_tool(argv, timeout=45.0)

    lines = out.splitlines()
    return {
        "ok": rc == 0,
        "target": str(p),
        "backend_used": Path(tool).name,
        "argv": argv,
        "returncode": rc,
        "total_lines": len(lines),
        "truncated": len(lines) > max_lines,
        "disassembly": "\n".join(lines[:max_lines]),
        "stderr": err.strip()[:1000] if err.strip() else "",
    }
