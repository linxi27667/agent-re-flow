"""Unified optional decompiler & dynamic-analysis bridge (zero runtime dependencies).

Provides a deterministic, token-budgeted read-only adapter layer across optional local
backends (Ghidra headless / MCP, Rizin / radare2, objdump / llvm-objdump, and Frida):
  - Honest local tool probing (never fabricates tool availability or output)
  - Offline mockable parsers for Rizin JSON (`aflj`/`izj`/`pdfj`), `objdump` / `llvm-objdump`
    disassembly text, and Ghidra headless JSON exports
  - Token-budgeted read-only query commands (`status`, `functions`, `strings_xrefs`, `disasm`, `pseudocode`)
  - Authorized read-only Frida diagnostic & protocol-logging hook template generator

Strictly for authorized software interoperability, embedded firmware recovery,
debugging, and defensive security research.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from agent_re_flow.doctor import _probe_binary, _shallow_search_dirs

SUPPORTED_DECOMPILER_ACTIONS: tuple[str, ...] = (
    "status",
    "functions",
    "strings_xrefs",
    "disasm",
    "pseudocode",
)

SUPPORTED_BACKENDS: tuple[str, ...] = (
    "auto",
    "ghidra",
    "rizin",
    "objdump",
)

SUPPORTED_HOOK_TEMPLATES: tuple[str, ...] = (
    "native_trace",
    "buffer_logger",
    "export_enum",
    "objc_or_java_trace",
)

_OBJDUMP_FUNC_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{4,16})\s+<([^>]+)>:\s*$")
_OBJDUMP_INSN_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s+)+)\s*(.*)$")


def _clamp_int(val: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, int(val)))


def _run_cmd(argv: list[str], *, timeout: float = 45.0) -> tuple[int, str, str]:
    proc = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def _ghidra_extra_dirs() -> list[Path]:
    dirs = _shallow_search_dirs()
    env_dir = os.environ.get("GHIDRA_INSTALL_DIR") or os.environ.get("GHIDRA_HOME")
    if env_dir:
        p = Path(env_dir)
        for cand in (p, p / "support"):
            if cand.is_dir():
                dirs.insert(0, cand)
    if platform.system() == "Windows":
        for root in (Path(r"C:\Program Files\Ghidra"), Path(r"C:\Tools\Ghidra")):
            if root.is_dir():
                dirs.append(root)
                try:
                    for sub in root.iterdir():
                        sup = sub / "support"
                        if sup.is_dir():
                            dirs.append(sup)
                except OSError:
                    pass
    return dirs


def probe_decompiler_backends() -> dict[str, Any]:
    """Honestly probe optional local decompiler, disassembler, and Frida backends."""
    extra_dirs = _shallow_search_dirs()
    ghidra_dirs = _ghidra_extra_dirs()

    ghidra_headless = _probe_binary(
        ["analyzeHeadless", "analyzeHeadless.bat"],
        None,
        "Install Ghidra and add `<GHIDRA_INSTALL_DIR>/support` to PATH or set GHIDRA_INSTALL_DIR.",
        extra_search_dirs=ghidra_dirs,
    )
    ghidra_mcp_url = (os.environ.get("GHIDRA_MCP_URL") or "").strip()
    ghidra_mcp: dict[str, Any] = {
        "configured": bool(ghidra_mcp_url),
        "endpoint": ghidra_mcp_url or None,
        "available": False,
        "note": (
            "Configured via GHIDRA_MCP_URL (not probed automatically during offline checks)."
            if ghidra_mcp_url
            else "Set GHIDRA_MCP_URL (e.g. http://127.0.0.1:8080) when running a local GhidraMCP bridge."
        ),
    }

    rizin = _probe_binary(
        ["rizin", "r2", "radare2"],
        ["-v"],
        "Install Rizin (https://rizin.re) or radare2 for CLI function/xref/disasm JSON queries.",
        extra_search_dirs=extra_dirs,
    )
    llvm_objdump = _probe_binary(
        ["llvm-objdump", "objdump", "arm-none-eabi-objdump"],
        ["--version"],
        "Install LLVM (`llvm-objdump`) or GNU binutils (`objdump` / `arm-none-eabi-objdump`).",
        extra_search_dirs=extra_dirs,
    )
    frida = _probe_binary(
        ["frida", "frida-trace", "frida-ps"],
        ["--version"],
        "Install Frida CLI tools (`uv tool install frida-tools`) for authorized dynamic tracing.",
        extra_search_dirs=extra_dirs,
    )

    backends: dict[str, dict[str, Any]] = {
        "ghidra_headless": ghidra_headless,
        "ghidra_mcp": ghidra_mcp,
        "rizin": rizin,
        "objdump": llvm_objdump,
        "frida": frida,
    }

    available_static: list[str] = []
    if rizin["available"]:
        available_static.append("rizin")
    if llvm_objdump["available"]:
        available_static.append("objdump")
    if ghidra_headless["available"]:
        available_static.append("ghidra")

    recommended_static = available_static[0] if available_static else "none"
    return {
        "backends": backends,
        "available_static_backends": available_static,
        "recommended_static_backend": recommended_static,
        "dynamic_frida_ready": bool(frida["available"]),
        "offline_parsers_ready": ["ghidra_json", "rizin_json", "objdump_text"],
        "honesty_note": (
            "Reported strictly from local PATH and environment probing. "
            "Offline JSON/text parsers work deterministically even when no external binary is installed."
        ),
    }


def _fmt_addr(val: Any) -> str:
    if isinstance(val, int):
        return hex(val)
    s = str(val or "").strip()
    if not s:
        return "0x0"
    if s.lower().startswith("0x"):
        return s.lower()
    try:
        return hex(int(s, 16)) if all(c in "0123456789abcdefABCDEF" for c in s) else s
    except ValueError:
        return s


# ---------------------------------------------------------------------------
# Deterministic offline mockable parsers (Rizin / radare2, objdump, Ghidra)
# ---------------------------------------------------------------------------


def parse_rizin_functions_json(
    raw_json: str | list[dict[str, Any]],
    *,
    max_items: int = 80,
    filter_text: str | None = None,
) -> dict[str, Any]:
    """Parse Rizin / radare2 `aflj` JSON output into token-budgeted function summaries."""
    parsed = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
    if not isinstance(parsed, list):
        raise ValueError("Rizin `aflj` payload must be a JSON list of function objects.")

    flt = filter_text.lower().strip() if filter_text else None
    functions: list[dict[str, Any]] = []
    for item in parsed:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("realname") or "unnamed")
        if flt and flt not in name.lower():
            continue
        functions.append(
            {
                "name": name,
                "address": _fmt_addr(item.get("offset", item.get("addr", 0))),
                "size": int(item.get("size", item.get("realsz", 0)) or 0),
                "basic_blocks": int(item.get("nbbs", 0) or 0),
                "cyclomatic_complexity": int(item.get("cc", 0) or 0),
                "calltype": str(item.get("calltype", "")),
                "signature": str(item.get("signature", "")),
            }
        )

    cap = _clamp_int(max_items, 1, 500)
    return {
        "backend": "rizin",
        "format": "aflj",
        "total_functions": len(functions),
        "truncated": len(functions) > cap,
        "functions": functions[:cap],
    }


def parse_rizin_strings_json(
    raw_json: str | list[dict[str, Any]],
    *,
    max_items: int = 80,
    filter_text: str | None = None,
) -> dict[str, Any]:
    """Parse Rizin / radare2 `izj` JSON output into token-budgeted string & section summaries."""
    parsed = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
    if not isinstance(parsed, list):
        raise ValueError("Rizin `izj` payload must be a JSON list of string objects.")

    flt = filter_text.lower().strip() if filter_text else None
    strings: list[dict[str, Any]] = []
    for item in parsed:
        if not isinstance(item, dict):
            continue
        val = str(item.get("string", ""))
        if flt and flt not in val.lower():
            continue
        strings.append(
            {
                "vaddr": _fmt_addr(item.get("vaddr", 0)),
                "paddr": _fmt_addr(item.get("paddr", 0)),
                "length": int(item.get("length", len(val)) or 0),
                "section": str(item.get("section", "")),
                "encoding": str(item.get("type", "ascii")),
                "value": val[:240],
            }
        )

    cap = _clamp_int(max_items, 1, 500)
    return {
        "backend": "rizin",
        "format": "izj",
        "total_strings": len(strings),
        "truncated": len(strings) > cap,
        "strings": strings[:cap],
    }


def parse_rizin_disasm_json(
    raw_json: str | dict[str, Any] | list[dict[str, Any]],
    *,
    max_lines: int = 120,
) -> dict[str, Any]:
    """Parse Rizin / radare2 `pdfj` (or `pdj`) JSON into a line-capped disassembly slice."""
    parsed = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
    if isinstance(parsed, dict):
        func_name = str(parsed.get("name", ""))
        func_addr = _fmt_addr(parsed.get("addr", parsed.get("offset", 0)))
        ops = parsed.get("ops", [])
    elif isinstance(parsed, list):
        func_name = ""
        func_addr = _fmt_addr(parsed[0].get("offset", 0)) if parsed and isinstance(parsed[0], dict) else "0x0"
        ops = parsed
    else:
        raise ValueError("Rizin `pdfj`/`pdj` payload must be a JSON object or list.")

    lines: list[str] = []
    xrefs: list[dict[str, str]] = []
    for op in ops:
        if not isinstance(op, dict):
            continue
        addr = _fmt_addr(op.get("offset", op.get("addr", 0)))
        dis = str(op.get("disasm") or op.get("opcode") or "").strip()
        if not dis:
            continue
        comment = str(op.get("comment") or "").strip()
        line = f"{addr}:  {dis}" + (f"  ; {comment}" if comment else "")
        lines.append(line)
        if op.get("type") in ("call", "ucall", "jmp", "cjmp") and "jump" in op:
            xrefs.append({"from": addr, "to": _fmt_addr(op["jump"]), "kind": str(op["type"])})

    cap = _clamp_int(max_lines, 1, 1000)
    return {
        "backend": "rizin",
        "format": "pdfj",
        "function": func_name,
        "address": func_addr,
        "total_lines": len(lines),
        "truncated": len(lines) > cap,
        "disassembly": "\n".join(lines[:cap]),
        "control_flow_xrefs": xrefs[:60],
    }


def parse_objdump_disasm(
    raw_text: str,
    *,
    symbol: str | None = None,
    max_items: int = 80,
    max_lines: int = 120,
) -> dict[str, Any]:
    """Parse GNU `objdump` or `llvm-objdump` disassembly output into structured functions and lines."""
    functions: list[dict[str, Any]] = []
    current_func: dict[str, Any] | None = None
    selected_lines: list[str] = []
    all_lines: list[str] = []
    sym_lower = symbol.lower().strip() if symbol else None

    for raw_line in raw_text.splitlines():
        m_fn = _OBJDUMP_FUNC_RE.match(raw_line.strip())
        if m_fn:
            addr_hex, fn_name = m_fn.group(1), m_fn.group(2)
            current_func = {
                "name": fn_name,
                "address": f"0x{addr_hex.lower().lstrip('0') or '0'}",
                "instruction_count": 0,
                "lines": [],
            }
            functions.append(current_func)
            header = f"{current_func['address']} <{fn_name}>:"
            all_lines.append(header)
            if sym_lower is None or sym_lower in fn_name.lower():
                selected_lines.append(header)
            continue

        m_in = _OBJDUMP_INSN_RE.match(raw_line)
        if m_in:
            addr_hex, _raw_bytes, mnem = m_in.group(1), m_in.group(2), m_in.group(3).strip()
            norm_addr = f"0x{addr_hex.lower().lstrip('0') or '0'}"
            formatted = f"  {norm_addr}:  {mnem}"
            all_lines.append(formatted)
            if current_func is not None:
                current_func["instruction_count"] += 1
                if len(current_func["lines"]) < 300:
                    current_func["lines"].append(formatted)
                if sym_lower is None or sym_lower in current_func["name"].lower():
                    selected_lines.append(formatted)
            elif sym_lower is None:
                selected_lines.append(formatted)

    cap_items = _clamp_int(max_items, 1, 500)
    cap_lines = _clamp_int(max_lines, 1, 1000)
    target_lines = selected_lines if sym_lower else all_lines

    summary_funcs = [
        {
            "name": f["name"],
            "address": f["address"],
            "instruction_count": f["instruction_count"],
        }
        for f in functions
        if sym_lower is None or sym_lower in f["name"].lower()
    ]

    return {
        "backend": "objdump",
        "format": "objdump_text",
        "total_functions": len(summary_funcs),
        "functions_truncated": len(summary_funcs) > cap_items,
        "functions": summary_funcs[:cap_items],
        "total_lines": len(target_lines),
        "truncated": len(target_lines) > cap_lines,
        "disassembly": "\n".join(target_lines[:cap_lines]),
    }


def parse_ghidra_headless_json(
    raw_json: str | dict[str, Any],
    *,
    symbol: str | None = None,
    max_items: int = 80,
    max_lines: int = 120,
) -> dict[str, Any]:
    """Parse structured Ghidra headless / GhidraMCP JSON exports with token-budgeting."""
    parsed = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
    if not isinstance(parsed, dict):
        raise ValueError("Ghidra headless JSON payload must be a JSON object.")

    cap_items = _clamp_int(max_items, 1, 500)
    cap_lines = _clamp_int(max_lines, 1, 1000)
    sym_lower = symbol.lower().strip() if symbol else None

    raw_funcs = parsed.get("functions") or []
    funcs: list[dict[str, Any]] = []
    pseudocode_blocks: list[str] = []

    for f in raw_funcs:
        if not isinstance(f, dict):
            continue
        name = str(f.get("name", "unnamed"))
        if sym_lower and sym_lower not in name.lower():
            continue
        entry = _fmt_addr(f.get("entry", f.get("address", 0)))
        sig = str(f.get("signature", ""))
        funcs.append(
            {
                "name": name,
                "address": entry,
                "size": int(f.get("size", 0) or 0),
                "signature": sig,
                "calling_convention": str(f.get("calling_convention", "")),
                "xref_count": len(f.get("xrefs", []) or []),
            }
        )
        code = str(f.get("pseudocode") or f.get("decompiled") or "").strip()
        if code:
            pseudocode_blocks.append(f"// {name} @ {entry}\n{code}")

    # Also support top-level `decompiled` / `pseudocode` string or mapping
    top_pseudo = parsed.get("pseudocode") or parsed.get("decompiled")
    if isinstance(top_pseudo, str) and top_pseudo.strip():
        pseudocode_blocks.insert(0, top_pseudo.strip())
    elif isinstance(top_pseudo, dict):
        for fname, code in top_pseudo.items():
            if sym_lower and sym_lower not in str(fname).lower():
                continue
            pseudocode_blocks.append(f"// {fname}\n{str(code).strip()}")

    raw_strings = parsed.get("strings") or []
    strings: list[dict[str, Any]] = []
    for s in raw_strings:
        if isinstance(s, dict):
            val = str(s.get("value", s.get("string", "")))
            if sym_lower and sym_lower not in val.lower():
                continue
            strings.append(
                {
                    "address": _fmt_addr(s.get("address", s.get("vaddr", 0))),
                    "value": val[:240],
                    "xrefs": [str(x) for x in (s.get("xrefs") or [])[:12]],
                }
            )
        elif isinstance(s, str):
            if sym_lower and sym_lower not in s.lower():
                continue
            strings.append({"address": "0x0", "value": s[:240], "xrefs": []})

    raw_xrefs = parsed.get("xrefs") or []
    xrefs: list[dict[str, str]] = []
    for x in raw_xrefs:
        if not isinstance(x, dict):
            continue
        rec = {
            "from": _fmt_addr(x.get("from", 0)),
            "to": _fmt_addr(x.get("to", 0)),
            "type": str(x.get("type", "DATA")),
            "symbol": str(x.get("symbol", "")),
        }
        if sym_lower and sym_lower not in rec["symbol"].lower() and sym_lower not in rec["to"].lower():
            continue
        xrefs.append(rec)

    pseudo_lines = "\n\n".join(pseudocode_blocks).splitlines()
    return {
        "backend": "ghidra",
        "format": "ghidra_json",
        "program": str(parsed.get("program", "")),
        "architecture": str(parsed.get("architecture", parsed.get("language", ""))),
        "total_functions": len(funcs),
        "functions_truncated": len(funcs) > cap_items,
        "functions": funcs[:cap_items],
        "total_strings": len(strings),
        "strings_truncated": len(strings) > cap_items,
        "strings": strings[:cap_items],
        "total_xrefs": len(xrefs),
        "xrefs_truncated": len(xrefs) > cap_items,
        "xrefs": xrefs[:cap_items],
        "pseudocode_total_lines": len(pseudo_lines),
        "pseudocode_truncated": len(pseudo_lines) > cap_lines,
        "pseudocode": "\n".join(pseudo_lines[:cap_lines]),
    }


# ---------------------------------------------------------------------------
# Unified Token-Budgeted Read-Only Query Interface
# ---------------------------------------------------------------------------


def _select_live_backend(requested: str, probe: dict[str, Any]) -> str:
    req = requested.lower().strip()
    if req != "auto":
        return req
    return str(probe.get("recommended_static_backend", "none"))


def _query_offline_fixture(
    offline_path: Path,
    *,
    action: str,
    backend: str,
    symbol: str | None,
    max_items: int,
    max_lines: int,
) -> dict[str, Any]:
    if not offline_path.is_file():
        raise FileNotFoundError(f"Offline decompiler fixture not found: {offline_path}")
    text = offline_path.read_text(encoding="utf-8", errors="replace")
    b = backend.lower().strip()

    # Auto-detect fixture format when backend == "auto"
    if b == "auto":
        stripped = text.lstrip()
        if stripped.startswith(("{", "[")):
            obj = json.loads(stripped)
            if isinstance(obj, dict) and ("ops" in obj):
                b = "rizin"
            elif isinstance(obj, dict) and any(k in obj for k in ("functions", "pseudocode", "decompiled", "program")):
                b = "ghidra"
            elif isinstance(obj, list):
                b = "rizin"
            else:
                b = "ghidra"
        else:
            b = "objdump"

    if b == "objdump":
        parsed = parse_objdump_disasm(text, symbol=symbol, max_items=max_items, max_lines=max_lines)
        return {
            "ok": True,
            "mode": "offline_fixture",
            "action": action,
            "backend_used": "objdump(offline)",
            "source_file": str(offline_path),
            "token_budget": {"max_items": max_items, "max_lines": max_lines},
            "data": parsed,
        }

    if b == "ghidra":
        parsed = parse_ghidra_headless_json(text, symbol=symbol, max_items=max_items, max_lines=max_lines)
        return {
            "ok": True,
            "mode": "offline_fixture",
            "action": action,
            "backend_used": "ghidra(offline)",
            "source_file": str(offline_path),
            "token_budget": {"max_items": max_items, "max_lines": max_lines},
            "data": parsed,
        }

    if b == "rizin":
        obj = json.loads(text)
        if action == "functions":
            parsed = parse_rizin_functions_json(obj, max_items=max_items, filter_text=symbol)
        elif action == "strings_xrefs":
            parsed = parse_rizin_strings_json(obj, max_items=max_items, filter_text=symbol)
        else:
            parsed = parse_rizin_disasm_json(obj, max_lines=max_lines)
        return {
            "ok": True,
            "mode": "offline_fixture",
            "action": action,
            "backend_used": "rizin(offline)",
            "source_file": str(offline_path),
            "token_budget": {"max_items": max_items, "max_lines": max_lines},
            "data": parsed,
        }

    raise ValueError(f"Unsupported backend for offline parsing: {backend!r}")


def query_decompiler(
    target: str | Path | None = None,
    *,
    action: str = "status",
    backend: str = "auto",
    symbol: str | None = None,
    address: str | None = None,
    max_items: int = 80,
    max_lines: int = 120,
    offline_input: str | Path | None = None,
    timeout_sec: float = 45.0,
) -> dict[str, Any]:
    """Run a token-budgeted read-only decompiler/disassembler query across optional backends."""
    act = action.lower().strip()
    if act not in SUPPORTED_DECOMPILER_ACTIONS:
        raise ValueError(f"Unsupported action {action!r}. Choose one of: {', '.join(SUPPORTED_DECOMPILER_ACTIONS)}")

    req_backend = backend.lower().strip()
    if req_backend not in SUPPORTED_BACKENDS:
        raise ValueError(f"Unsupported backend {backend!r}. Choose one of: {', '.join(SUPPORTED_BACKENDS)}")

    cap_items = _clamp_int(max_items, 1, 500)
    cap_lines = _clamp_int(max_lines, 1, 1000)

    probe = probe_decompiler_backends()
    if act == "status":
        return {
            "ok": True,
            "action": "status",
            **probe,
        }

    if offline_input is not None:
        return _query_offline_fixture(
            Path(offline_input).resolve(),
            action=act,
            backend=req_backend,
            symbol=symbol,
            max_items=cap_items,
            max_lines=cap_lines,
        )

    if not target:
        raise ValueError(f"target binary path is required for action={act!r}")

    target_p = Path(target).resolve()
    if not target_p.is_file():
        raise FileNotFoundError(f"Target artifact not found: {target_p}")

    chosen = _select_live_backend(req_backend, probe)
    if chosen == "none":
        return {
            "ok": False,
            "action": act,
            "target": str(target_p),
            "backend_used": "none",
            "available_static_backends": probe["available_static_backends"],
            "error": (
                "No local decompiler/disassembler backend (rizin/r2, objdump/llvm-objdump, or Ghidra) "
                "is installed on this host."
            ),
            "next_steps": [
                "Install Rizin (`rizin`) or GNU/LLVM binutils (`objdump`/`llvm-objdump`) or Ghidra.",
                "Or pass `--offline-input <exported.json|disasm.txt>` to parse pre-captured output deterministically.",
                "Or escalate via `agent-re rea run analyze <target>` when morluto/rea is available.",
            ],
        }

    if chosen == "rizin":
        rz_exe = probe["backends"]["rizin"].get("executable")
        if not rz_exe:
            return {
                "ok": False,
                "action": act,
                "target": str(target_p),
                "backend_used": "none",
                "error": "Rizin / radare2 is not installed on this host.",
                "install_hint": probe["backends"]["rizin"].get("install_hint", ""),
            }
        if act == "functions":
            rc, out, err = _run_cmd([rz_exe, "-q", "-c", "aaa; aflj", str(target_p)], timeout=timeout_sec)
            if rc != 0 or not out.strip():
                return {"ok": False, "action": act, "target": str(target_p), "backend_used": Path(rz_exe).name, "error": err.strip()[:800] or "Rizin returned empty output"}
            return {
                "ok": True,
                "mode": "live",
                "action": act,
                "target": str(target_p),
                "backend_used": Path(rz_exe).name,
                "token_budget": {"max_items": cap_items, "max_lines": cap_lines},
                "data": parse_rizin_functions_json(out, max_items=cap_items, filter_text=symbol),
            }
        if act == "strings_xrefs":
            rc, out, err = _run_cmd([rz_exe, "-q", "-c", "izj", str(target_p)], timeout=timeout_sec)
            if rc != 0 or not out.strip():
                return {"ok": False, "action": act, "target": str(target_p), "backend_used": Path(rz_exe).name, "error": err.strip()[:800] or "Rizin returned empty output"}
            return {
                "ok": True,
                "mode": "live",
                "action": act,
                "target": str(target_p),
                "backend_used": Path(rz_exe).name,
                "token_budget": {"max_items": cap_items, "max_lines": cap_lines},
                "data": parse_rizin_strings_json(out, max_items=cap_items, filter_text=symbol),
            }
        if act in ("disasm", "pseudocode"):
            seek_expr = address or symbol or "entry0"
            if any(ch in seek_expr for ch in (";", "&", "|", "`", "$", "\n", "\r")):
                raise ValueError(f"Invalid symbol or address expression: {seek_expr!r}")
            rz_cmd = f"aaa; s {seek_expr}; pdfj"
            rc, out, err = _run_cmd([rz_exe, "-q", "-c", rz_cmd, str(target_p)], timeout=timeout_sec)
            if rc != 0 or not out.strip():
                return {"ok": False, "action": act, "target": str(target_p), "backend_used": Path(rz_exe).name, "error": err.strip()[:800] or "Rizin returned empty output"}
            data = parse_rizin_disasm_json(out, max_lines=cap_lines)
            note = (
                "Rizin CLI returns assembly (`pdfj`); install rz-ghidra or Ghidra headless for C pseudocode."
                if act == "pseudocode"
                else ""
            )
            return {
                "ok": True,
                "mode": "live",
                "action": act,
                "target": str(target_p),
                "backend_used": Path(rz_exe).name,
                "token_budget": {"max_items": cap_items, "max_lines": cap_lines},
                "note": note,
                "data": data,
            }

    if chosen == "objdump":
        od_exe = probe["backends"]["objdump"].get("executable")
        if not od_exe:
            return {
                "ok": False,
                "action": act,
                "target": str(target_p),
                "backend_used": "none",
                "error": "Neither `llvm-objdump` nor `objdump` is installed on this host.",
                "install_hint": probe["backends"]["objdump"].get("install_hint", ""),
            }
        if act == "pseudocode":
            return {
                "ok": False,
                "action": act,
                "target": str(target_p),
                "backend_used": Path(od_exe).name,
                "error": "objdump provides assembly disassembly only, not C pseudocode. Use Ghidra or `--action disasm`.",
            }
        argv = [od_exe, "-d", "-C"]
        if symbol:
            argv.append(f"--disassemble={symbol}")
        argv.append(str(target_p))
        rc, out, err = _run_cmd(argv, timeout=timeout_sec)
        if rc != 0 or not out.strip():
            return {
                "ok": False,
                "action": act,
                "target": str(target_p),
                "backend_used": Path(od_exe).name,
                "error": err.strip()[:800] or f"{Path(od_exe).name} returned exit code {rc}",
            }
        parsed = parse_objdump_disasm(out, symbol=symbol, max_items=cap_items, max_lines=cap_lines)
        return {
            "ok": True,
            "mode": "live",
            "action": act,
            "target": str(target_p),
            "backend_used": Path(od_exe).name,
            "token_budget": {"max_items": cap_items, "max_lines": cap_lines},
            "data": parsed,
        }

    if chosen == "ghidra":
        gh_exe = probe["backends"]["ghidra_headless"].get("executable")
        if not gh_exe:
            return {
                "ok": False,
                "action": act,
                "target": str(target_p),
                "backend_used": "none",
                "error": "Ghidra `analyzeHeadless` is not installed on this host.",
                "install_hint": probe["backends"]["ghidra_headless"].get("install_hint", ""),
            }
        return {
            "ok": False,
            "action": act,
            "target": str(target_p),
            "backend_used": Path(gh_exe).name,
            "error": (
                "Ghidra headless requires a project workspace and export post-script; "
                "run analyzeHeadless to emit a JSON summary and pass `--offline-input <ghidra_export.json>` "
                "or escalate via `agent-re rea run decompile <target>`."
            ),
            "recommended_command": [
                gh_exe,
                "<ghidra_project_dir>",
                "agent_re_proj",
                "-import",
                str(target_p),
                "-readOnly",
                "-postScript",
                "ExportSummaryJson.py",
                "ghidra_export.json",
            ],
        }

    raise ValueError(f"Unhandled backend: {chosen!r}")


# ---------------------------------------------------------------------------
# Authorized Read-Only Frida Hook Script Template Generator
# ---------------------------------------------------------------------------


def _safe_js_str(val: str) -> str:
    return json.dumps(str(val))


def generate_hook_template(
    template_kind: str = "native_trace",
    *,
    module_name: str | None = None,
    target_symbol: str | None = None,
    offset: str | None = None,
    arg_count: int = 4,
    max_bytes: int = 128,
    max_items: int = 100,
    out_path: str | Path | None = None,
) -> dict[str, Any]:
    """Generate a strictly read-only, authorized Frida diagnostic instrumentation template.

    Supports passive observation only (function entry/exit tracing, bounded protocol buffer
    hexdumping, and module export/import enumeration). Never generates bypasses or patching code.
    """
    kind = template_kind.lower().strip()
    if kind not in SUPPORTED_HOOK_TEMPLATES:
        raise ValueError(
            f"Unsupported template_kind {template_kind!r}. Choose one of: {', '.join(SUPPORTED_HOOK_TEMPLATES)}"
        )

    n_args = _clamp_int(arg_count, 0, 8)
    n_bytes = _clamp_int(max_bytes, 16, 4096)
    n_items = _clamp_int(max_items, 1, 500)
    mod_js = _safe_js_str(module_name) if module_name else "null"
    sym_js = _safe_js_str(target_symbol or "target_function")
    off_js = _safe_js_str(offset) if offset else "null"

    header = (
        "// ============================================================================\n"
        "// agent-re-flow — Authorized Read-Only Frida Diagnostic Template\n"
        f"// Template : {kind}\n"
        "// Policy   : Passive observation ONLY (authorized debugging, interoperability,\n"
        "//            firmware/protocol diagnostics, and defensive hardening).\n"
        "//            Does NOT patch memory, alter control flow, or bypass controls.\n"
        "// ============================================================================\n"
        "'use strict';\n\n"
    )

    if kind == "native_trace":
        body = f"""const MODULE_NAME = {mod_js};
const SYMBOL_NAME = {sym_js};
const OFFSET_HEX = {off_js};
const ARG_COUNT = {n_args};

function resolveTarget() {{
  if (OFFSET_HEX !== null && MODULE_NAME !== null) {{
    const mod = Process.getModuleByName(MODULE_NAME);
    return mod.base.add(ptr(OFFSET_HEX));
  }}
  return Module.findExportByName(MODULE_NAME, SYMBOL_NAME);
}}

const targetPtr = resolveTarget();
if (!targetPtr) {{
  console.error('[agent-re] Symbol/offset not found:', MODULE_NAME, SYMBOL_NAME, OFFSET_HEX);
}} else {{
  console.log('[agent-re] Attaching read-only trace @ ' + targetPtr);
  Interceptor.attach(targetPtr, {{
    onEnter(args) {{
      const captured = [];
      for (let i = 0; i < ARG_COUNT; i++) {{
        captured.push(args[i].toString());
      }}
      this._tid = this.threadId;
      console.log(JSON.stringify({{
        event: 'enter',
        symbol: SYMBOL_NAME,
        tid: this._tid,
        args: captured
      }}));
    }},
    onLeave(retval) {{
      console.log(JSON.stringify({{
        event: 'leave',
        symbol: SYMBOL_NAME,
        tid: this._tid,
        retval: retval.toString()
      }}));
    }}
  }});
}}
"""
    elif kind == "buffer_logger":
        body = f"""const MODULE_NAME = {mod_js};
const SYMBOL_NAME = {sym_js};
const MAX_CAPTURE_BYTES = {n_bytes};
// Default signature assumption: fn(handle_or_fd, buf_ptr, len, ...)
const BUF_ARG_INDEX = 1;
const LEN_ARG_INDEX = 2;

function toHex(ptrVal, count) {{
  const bounded = Math.min(Math.max(0, count), MAX_CAPTURE_BYTES);
  if (bounded === 0 || ptrVal.isNull()) return '';
  const bytes = new Uint8Array(ptrVal.readByteArray(bounded));
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}}

const targetPtr = Module.findExportByName(MODULE_NAME, SYMBOL_NAME);
if (!targetPtr) {{
  console.error('[agent-re] I/O symbol not found:', MODULE_NAME, SYMBOL_NAME);
}} else {{
  console.log('[agent-re] Read-only protocol buffer logger attached @ ' + targetPtr);
  Interceptor.attach(targetPtr, {{
    onEnter(args) {{
      const bufPtr = args[BUF_ARG_INDEX];
      const reqLen = args[LEN_ARG_INDEX].toInt32();
      const hex = toHex(bufPtr, reqLen);
      if (hex.length > 0) {{
        // Emit JSONL compatible with `agent-re protocol <capture.jsonl>`
        console.log(JSON.stringify({{
          label: SYMBOL_NAME,
          length: Math.min(reqLen, MAX_CAPTURE_BYTES),
          hex: hex
        }}));
      }}
    }}
  }});
}}
"""
    elif kind == "export_enum":
        body = f"""const MODULE_FILTER = {mod_js};
const SYMBOL_FILTER = {sym_js};
const MAX_ITEMS = {n_items};

const results = [];
for (const mod of Process.enumerateModules()) {{
  if (MODULE_FILTER && !mod.name.toLowerCase().includes(MODULE_FILTER.toLowerCase())) {{
    continue;
  }}
  for (const exp of mod.enumerateExports()) {{
    if (SYMBOL_FILTER && SYMBOL_FILTER !== 'target_function' &&
        !exp.name.toLowerCase().includes(SYMBOL_FILTER.toLowerCase())) {{
      continue;
    }}
    results.push({{ module: mod.name, type: exp.type, name: exp.name, address: exp.address.toString() }});
    if (results.length >= MAX_ITEMS) break;
  }}
  if (results.length >= MAX_ITEMS) break;
}}
console.log(JSON.stringify({{ total_emitted: results.length, exports: results }}, null, 2));
"""
    else:  # objc_or_java_trace
        body = f"""const TARGET_CLASS = {mod_js} || 'com.example.AppService';
const TARGET_METHOD = {sym_js};

if (typeof Java !== 'undefined' && Java.available) {{
  Java.perform(() => {{
    const cls = Java.use(TARGET_CLASS);
    const overloads = cls[TARGET_METHOD] ? cls[TARGET_METHOD].overloads : [];
    console.log('[agent-re] Java passive trace on ' + TARGET_CLASS + '.' + TARGET_METHOD + ' (' + overloads.length + ' overloads)');
    for (const ov of overloads) {{
      ov.implementation = function (...callArgs) {{
        console.log(JSON.stringify({{ runtime: 'java', event: 'enter', target: TARGET_CLASS + '.' + TARGET_METHOD, argc: callArgs.length }}));
        const res = ov.apply(this, callArgs);
        console.log(JSON.stringify({{ runtime: 'java', event: 'leave', target: TARGET_CLASS + '.' + TARGET_METHOD, resultType: typeof res }}));
        return res;
      }};
    }}
  }});
}} else if (typeof ObjC !== 'undefined' && ObjC.available) {{
  const cls = ObjC.classes[TARGET_CLASS];
  if (cls && cls[TARGET_METHOD]) {{
    Interceptor.attach(cls[TARGET_METHOD].implementation, {{
      onEnter() {{
        console.log(JSON.stringify({{ runtime: 'objc', event: 'enter', target: TARGET_CLASS + ' ' + TARGET_METHOD }}));
      }},
      onLeave(retval) {{
        console.log(JSON.stringify({{ runtime: 'objc', event: 'leave', target: TARGET_CLASS + ' ' + TARGET_METHOD, retval: retval.toString() }}));
      }}
    }});
  }}
}} else {{
  console.log('[agent-re] Neither Java nor ObjC runtime is active in target process.');
}}
"""

    script = header + body
    frida_avail = bool(shutil.which("frida") or shutil.which("frida-ps"))
    result: dict[str, Any] = {
        "ok": True,
        "template_kind": kind,
        "read_only": True,
        "authorized_use_only": True,
        "frida_available": frida_avail,
        "parameters": {
            "module_name": module_name,
            "target_symbol": target_symbol or "target_function",
            "offset": offset,
            "arg_count": n_args,
            "max_bytes": n_bytes,
            "max_items": n_items,
        },
        "run_command_hint": "frida -n <authorized_process> -l <script.js> --no-pause",
        "script": script,
    }

    if out_path is not None:
        op = Path(out_path).resolve()
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(script, encoding="utf-8")
        result["out_path"] = str(op)

    return result
