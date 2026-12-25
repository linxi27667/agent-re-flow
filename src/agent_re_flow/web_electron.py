"""Pure-Python Electron ASAR inspector/extractor and JavaScript/Web bundle analyzer."""

from __future__ import annotations

import json
import re
import struct
from pathlib import Path
from typing import Any

from agent_re_flow.binary_parser import parse_asar

HEX_ESC_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
UNI_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
API_PATH_RE = re.compile(r"""["'](/(?:api|v[0-9]+|auth|graphql|ws|rpc|internal|admin)[/A-Za-z0-9_.{}:?-]*)["']""")
FULL_URL_RE = re.compile(r"""["'](https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+)["']""")
WS_URL_RE = re.compile(r"""["'](wss?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+)["']""")
HEADER_RE = re.compile(r"""["']((?:X-[A-Za-z0-9-]+|Authorization|x-api-key|x-signature|x-timestamp|x-nonce))["']""", re.IGNORECASE)
IPC_RE = re.compile(r"""ipc(?:Main|Renderer)\.(?:handle|on|invoke|send|sendSync)\(\s*["']([^"']+)["']""")
FETCH_RE = re.compile(r"""\b(?:fetch|axios\.(?:get|post|put|delete|patch))\(\s*["'`]([^"'`]+)["'`]""")
SOURCE_MAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s]+)")


def unescape_js_literals(text: str) -> str:
    """Decode common \\xHH and \\uHHHH string obfuscation escapes safely."""
    out = HEX_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
    out = UNI_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), out)
    return out


def analyze_javascript_text(text: str, source_name: str = "<inline>") -> dict[str, Any]:
    """Analyze a JavaScript / TypeScript / Electron bundle for routes, IPC, headers, and obfuscation."""
    decoded = unescape_js_literals(text)
    hex_escape_count = len(HEX_ESC_RE.findall(text))
    unicode_escape_count = len(UNI_ESC_RE.findall(text))
    eval_calls = len(re.findall(r"\b(?:eval|Function)\s*\(", decoded))

    api_paths = sorted(set(API_PATH_RE.findall(decoded)))[:100]
    urls = sorted(set(FULL_URL_RE.findall(decoded)))[:100]
    websockets = sorted(set(WS_URL_RE.findall(decoded)))[:50]
    headers = sorted(set(HEADER_RE.findall(decoded)))[:50]
    ipc_channels = sorted(set(IPC_RE.findall(decoded)))[:100]
    fetch_targets = sorted(set(FETCH_RE.findall(decoded)))[:100]
    source_maps = sorted(set(SOURCE_MAP_RE.findall(text)))[:20]

    obfuscation_signals: list[str] = []
    if hex_escape_count >= 10:
        obfuscation_signals.append(f"hex_escapes({hex_escape_count})")
    if unicode_escape_count >= 10:
        obfuscation_signals.append(f"unicode_escapes({unicode_escape_count})")
    if eval_calls > 0:
        obfuscation_signals.append(f"dynamic_eval_or_Function({eval_calls})")
    if "_0x" in text:
        obfuscation_signals.append("javascript_obfuscator_0x_identifiers")

    return {
        "source": source_name,
        "size_chars": len(text),
        "lines": text.count("\n") + 1,
        "obfuscation_signals": obfuscation_signals,
        "hex_escape_count": hex_escape_count,
        "unicode_escape_count": unicode_escape_count,
        "source_maps": source_maps,
        "api_paths": api_paths,
        "urls": urls,
        "websockets": websockets,
        "auth_and_custom_headers": headers,
        "electron_ipc_channels": ipc_channels,
        "fetch_targets": fetch_targets,
    }


def extract_asar_archive(asar_path: str | Path, out_dir: str | Path, *, max_files: int = 500) -> dict[str, Any]:
    """Safely extract files from an Electron .asar archive (with path traversal protection)."""
    src = Path(asar_path).resolve()
    dst = Path(out_dir).resolve()
    data = src.read_bytes()
    meta = parse_asar(data)
    if not meta.get("valid"):
        raise ValueError(f"Invalid ASAR archive: {meta.get('error')}")

    header_size = struct.unpack_from("<I", data, 4)[0]
    json_len = struct.unpack_from("<I", data, 12)[0]
    header = json.loads(data[16 : 16 + json_len].decode("utf-8"))
    payload_base = 8 + header_size

    dst.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []
    skipped_unpacked: list[str] = []

    def _walk(node: dict[str, Any], prefix: str) -> None:
        children = node.get("files", {})
        if not isinstance(children, dict):
            return
        for name, entry in children.items():
            if len(extracted) >= max_files:
                return
            rel = f"{prefix}/{name}" if prefix else name
            if "files" in entry:
                _walk(entry, rel)
                continue
            if entry.get("unpacked"):
                skipped_unpacked.append(rel)
                continue
            target = (dst / rel).resolve()
            if not str(target).startswith(str(dst)):
                continue  # Block path traversal
            off = int(entry.get("offset", 0))
            size = int(entry.get("size", 0))
            start = payload_base + off
            end = start + size
            if 0 <= start <= end <= len(data):
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data[start:end])
                extracted.append(rel)

    _walk(header, "")
    return {
        "source": str(src),
        "output_dir": str(dst),
        "extracted_count": len(extracted),
        "skipped_unpacked_count": len(skipped_unpacked),
        "extracted_files": extracted[:100],
    }


def analyze_web_or_electron(
    path: str | Path,
    *,
    extract_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Analyze a JavaScript file, directory of JS files, or Electron .asar archive."""
    p = Path(path).resolve()
    if not p.exists():
        raise FileNotFoundError(f"Target not found: {p}")

    if p.is_file() and p.suffix.lower() == ".asar":
        data = p.read_bytes()
        asar_info = parse_asar(data)
        result: dict[str, Any] = {
            "target": str(p),
            "kind": "electron_asar",
            "asar": asar_info,
            "js_findings": [],
        }
        # Inspect up to 25 JS files directly from the ASAR payload in memory
        if asar_info.get("valid"):
            base = int(asar_info["payload_base_offset"])
            inspected = 0
            for f in asar_info.get("files", []):
                if inspected >= 25:
                    break
                if f["path"].endswith((".js", ".mjs", ".cjs")) and not f.get("unpacked") and f.get("offset") is not None:
                    start = base + int(f["offset"])
                    end = start + int(f["size"])
                    if 0 <= start <= end <= len(data) and int(f["size"]) <= 2 * 1024 * 1024:
                        txt = data[start:end].decode("utf-8", errors="replace")
                        result["js_findings"].append(analyze_javascript_text(txt, source_name=f["path"]))
                        inspected += 1
        if extract_dir is not None:
            result["extraction"] = extract_asar_archive(p, extract_dir)
        return result

    if p.is_file():
        txt = p.read_text(encoding="utf-8", errors="replace")
        return {
            "target": str(p),
            "kind": "javascript_file",
            "analysis": analyze_javascript_text(txt, source_name=p.name),
        }

    # Directory scan of JS/TS files
    js_files = sorted(
        f for f in p.rglob("*")
        if f.is_file() and f.suffix.lower() in (".js", ".mjs", ".cjs", ".ts") and "node_modules" not in f.parts
    )[:50]
    findings = [
        analyze_javascript_text(f.read_text(encoding="utf-8", errors="replace"), source_name=str(f.relative_to(p)))
        for f in js_files
    ]
    return {
        "target": str(p),
        "kind": "javascript_directory",
        "scanned_files": len(findings),
        "js_findings": findings,
    }
