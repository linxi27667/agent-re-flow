"""Managed bridge to morluto/rea (REA: Reverse Engineer Anything) as the base engine.

Resolves REA execution strategy honestly:
  1. Installed `rea` / `rea-agents` binary in PATH
  2. Built local checkout (e.g. C:\\LinxiProjects\\Others\\rea\\scripts\\rea.mjs + dist/)
  3. On-demand `npx -y rea-agents@latest` when Node/npx is available
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from agent_re_flow.doctor import detect_local_rea_repo
from agent_re_flow.rea_catalog import (
    ECOSYSTEM_ADAPTERS,
    REA_NPM_PACKAGE,
    REA_UPSTREAM_REPO,
    REA_UPSTREAM_VERSION,
    search_rea_catalog,
)


def resolve_rea_invocation(prefer_npx: bool = False) -> dict[str, Any]:
    """Determine the exact executable argv prefix for invoking morluto/rea."""
    if not prefer_npx:
        for candidate in ("rea", "rea-agents", "rea.cmd", "rea-agents.cmd"):
            found = shutil.which(candidate)
            if found:
                return {
                    "available": True,
                    "mode": "global_cli",
                    "argv_prefix": [found],
                    "source": found,
                }

        local_repo = detect_local_rea_repo()
        node = shutil.which("node")
        if local_repo and node and (local_repo / "dist").is_dir():
            return {
                "available": True,
                "mode": "local_repo_dist",
                "argv_prefix": [node, str(local_repo / "scripts" / "rea.mjs")],
                "source": str(local_repo),
            }

    npx = shutil.which("npx") or shutil.which("npx.cmd")
    if npx:
        return {
            "available": True,
            "mode": "npx_on_demand",
            "argv_prefix": [npx, "-y", f"{REA_NPM_PACKAGE}@latest"],
            "source": f"npx:{REA_NPM_PACKAGE}",
        }

    local_repo = detect_local_rea_repo()
    return {
        "available": False,
        "mode": "unavailable",
        "argv_prefix": [],
        "source": str(local_repo) if local_repo else None,
        "hint": f"Install Node.js 22/24+ and run `npx -y {REA_NPM_PACKAGE}@latest setup` or build local checkout.",
    }


def rea_status() -> dict[str, Any]:
    """Return status of the morluto/rea base engine and forked companion ecosystem."""
    inv = resolve_rea_invocation()
    local_repo = detect_local_rea_repo()
    return {
        "base_engine": f"{REA_UPSTREAM_REPO}@{REA_UPSTREAM_VERSION}",
        "npm_package": REA_NPM_PACKAGE,
        "invocation": inv,
        "local_fork_checkout": str(local_repo) if local_repo else None,
        "local_fork_built": bool(local_repo and (local_repo / "dist").is_dir()),
        "ecosystem_adapters_count": len(ECOSYSTEM_ADAPTERS),
        "ecosystem_adapters": ECOSYSTEM_ADAPTERS,
    }


def run_rea_command(
    command: str,
    args: list[str] | None = None,
    *,
    json_output: bool = True,
    timeout_sec: float = 120.0,
    dry_run: bool = False,
    cwd: str | Path | None = None,
    prefer_npx: bool = False,
) -> dict[str, Any]:
    """Execute a morluto/rea CLI command safely, returning structured evidence."""
    cmd_name = command.strip().replace("_", "-")
    if not cmd_name or any(c in cmd_name for c in (";", "&", "|", "`", "$", "\n", "\r")):
        raise ValueError(f"Invalid REA command name: {command!r}")

    inv = resolve_rea_invocation(prefer_npx=prefer_npx)
    extra_args = list(args or [])
    if json_output and "--json" not in extra_args and cmd_name not in ("setup", "doctor"):
        extra_args.append("--json")

    full_argv = [*inv["argv_prefix"], cmd_name, *extra_args]
    if dry_run:
        return {
            "dry_run": True,
            "rea_mode": inv["mode"],
            "available": inv["available"],
            "argv": full_argv,
            "command": cmd_name,
        }

    if not inv["available"]:
        return {
            "ok": False,
            "executed": False,
            "rea_mode": inv["mode"],
            "error": inv.get("hint", "REA runtime is not available on this machine."),
            "command": cmd_name,
            "argv": full_argv,
        }

    try:
        proc = subprocess.run(
            full_argv,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "executed": True,
            "rea_mode": inv["mode"],
            "command": cmd_name,
            "argv": full_argv,
            "error": f"REA command timed out after {timeout_sec}s",
        }

    stdout = (proc.stdout or "").strip()
    stderr = (proc.stderr or "").strip()
    parsed_json: Any = None
    if stdout:
        try:
            parsed_json = json.loads(stdout)
        except Exception:
            parsed_json = None

    return {
        "ok": proc.returncode == 0,
        "executed": True,
        "rea_mode": inv["mode"],
        "command": cmd_name,
        "argv": full_argv,
        "returncode": proc.returncode,
        "parsed_json": parsed_json,
        "stdout": stdout[:8000] if parsed_json is None else None,
        "stderr": stderr[:4000] if stderr else "",
    }


def search_rea_tools(query: str = "", domain: str | None = None) -> dict[str, Any]:
    """Wrapper around rea_catalog.search_rea_catalog including live invocation status."""
    cat = search_rea_catalog(query=query, domain=domain)
    cat["invocation_mode"] = resolve_rea_invocation()["mode"]
    return cat
