"""Byte-level and structural artifact diff engine for RE triage & patch auditing.

Clean-room synthesis inspired by morluto/rea (`compare`) and single-property GUI container diffing:
  - Fast bounded byte-range diff with scalar interpretations (u8 delta, u16le, u32le)
  - Optional unified text diff for UTF-8 / GB18030 XML/JSON/JS/config artifacts
  - Structural diff: PE imports/exports, ELF needed libs, section size/entropy shifts,
    strings, IOCs, crypto constants, capabilities, and blue-team exposure score delta
"""

from __future__ import annotations

import difflib
import struct
from pathlib import Path
from typing import Any

from agent_re_flow.binary_parser import compute_hashes, triage_artifact
from agent_re_flow.exposure_audit import audit_exposure
from agent_re_flow.strings_crypto import extract_strings_and_iocs


def _safe_ascii(chunk: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)


def _looks_like_text(data: bytes) -> bool:
    if not data:
        return True
    sample = data[:4096]
    if b"\x00" in sample:
        return False
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127 or b >= 0x80)
    return (printable / len(sample)) >= 0.9


def _decode_text(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("gb18030", errors="replace")


def _compute_byte_diff_ranges(
    a: bytes,
    b: bytes,
    *,
    max_byte_ranges: int = 40,
    context_bytes: int = 4,
    merge_gap: int = 2,
) -> tuple[float, list[dict[str, Any]]]:
    """Compare bytes positionally, merge adjacent diffs within merge_gap, and compute similarity."""
    min_len = min(len(a), len(b))
    max_len = max(len(a), len(b))
    if max_len == 0:
        return 1.0, []

    # Fast similarity estimate across common prefix (bounded scan up to 8 MiB)
    scan_len = min(min_len, 8 * 1024 * 1024)
    changed_indices: list[int] = []
    same_count = 0

    for i in range(scan_len):
        if a[i] == b[i]:
            same_count += 1
        else:
            changed_indices.append(i)

    # Merge adjacent changed offsets
    merged: list[tuple[int, int]] = []
    for idx in changed_indices:
        if not merged or idx > merged[-1][1] + merge_gap + 1:
            merged.append((idx, idx))
        else:
            merged[-1] = (merged[-1][0], idx)

    if len(a) != len(b):
        if scan_len < min_len:
            tail_start = scan_len
        else:
            tail_start = min_len
        merged.append((tail_start, max_len - 1))

    denom = scan_len + (max_len - min_len)
    similarity = round(same_count / max(1, denom), 4)

    ranges: list[dict[str, Any]] = []
    for start, end in merged[:max_byte_ranges]:
        ca = a[start : min(len(a), end + 1)]
        cb = b[start : min(len(b), end + 1)]
        # Keep individual displayed hex slices compact
        disp_a = ca[:64]
        disp_b = cb[:64]
        entry: dict[str, Any] = {
            "offset_hex": hex(start),
            "length_a": len(ca),
            "length_b": len(cb),
            "before_hex": disp_a.hex(),
            "after_hex": disp_b.hex(),
            "before_ascii": _safe_ascii(disp_a),
            "after_ascii": _safe_ascii(disp_b),
        }
        if context_bytes > 0 and start > 0:
            ctx_s = max(0, start - context_bytes)
            entry["prefix_context_hex"] = a[ctx_s:start].hex()
        if len(ca) == len(cb) and 1 <= len(ca) <= 4:
            if len(ca) == 1:
                entry["u8_delta"] = cb[0] - ca[0]
            if len(ca) == 2:
                va = struct.unpack_from("<H", ca, 0)[0]
                vb = struct.unpack_from("<H", cb, 0)[0]
                entry["u16le_before"] = va
                entry["u16le_after"] = vb
                entry["u16le_delta"] = vb - va
            if len(ca) == 4:
                va = struct.unpack_from("<I", ca, 0)[0]
                vb = struct.unpack_from("<I", cb, 0)[0]
                entry["u32le_before"] = va
                entry["u32le_after"] = vb
                entry["u32le_delta"] = vb - va
        ranges.append(entry)

    return similarity, ranges


def _flatten_imports(triage: dict[str, Any]) -> set[str]:
    if triage["kind"] == "pe":
        out: set[str] = set()
        for dll, funcs in (triage["details"].get("imports") or {}).items():
            out.add(f"{dll}")
            for fn in funcs:
                out.add(f"{dll}!{fn}")
        return out
    if triage["kind"] == "elf":
        return set(triage["details"].get("needed_libraries") or [])
    return set()


def _diff_sections(triage_a: dict[str, Any], triage_b: dict[str, Any]) -> list[dict[str, Any]]:
    secs_a = {s["name"]: s for s in (triage_a["details"].get("sections") or []) if isinstance(s, dict) and s.get("name")}
    secs_b = {s["name"]: s for s in (triage_b["details"].get("sections") or []) if isinstance(s, dict) and s.get("name")}
    changes: list[dict[str, Any]] = []
    for name in sorted(set(secs_a) | set(secs_b)):
        sa = secs_a.get(name)
        sb = secs_b.get(name)
        if sa and not sb:
            changes.append({"name": name, "status": "removed"})
        elif sb and not sa:
            changes.append({"name": name, "status": "added"})
        elif sa and sb:
            sz_a = int(sa.get("raw_size", sa.get("size", 0)) or 0)
            sz_b = int(sb.get("raw_size", sb.get("size", 0)) or 0)
            ent_a = float(sa.get("entropy", 0.0) or 0.0)
            ent_b = float(sb.get("entropy", 0.0) or 0.0)
            if sz_a != sz_b or abs(ent_b - ent_a) >= 0.05:
                changes.append(
                    {
                        "name": name,
                        "status": "modified",
                        "size_a": sz_a,
                        "size_b": sz_b,
                        "size_delta": sz_b - sz_a,
                        "entropy_a": round(ent_a, 4),
                        "entropy_b": round(ent_b, 4),
                        "entropy_delta": round(ent_b - ent_a, 4),
                    }
                )
    return changes


def diff_artifacts(
    path_a: str | Path,
    path_b: str | Path,
    *,
    max_byte_ranges: int = 40,
    context_bytes: int = 4,
) -> dict[str, Any]:
    """Perform deterministic byte-level and structural diff between two artifacts."""
    pa = Path(path_a).resolve()
    pb = Path(path_b).resolve()
    if not pa.is_file():
        raise FileNotFoundError(f"Artifact A not found: {pa}")
    if not pb.is_file():
        raise FileNotFoundError(f"Artifact B not found: {pb}")

    data_a = pa.read_bytes()
    data_b = pb.read_bytes()
    hashes_a = compute_hashes(data_a)
    hashes_b = compute_hashes(data_b)
    identical = hashes_a["sha256"] == hashes_b["sha256"]

    similarity, byte_ranges = _compute_byte_diff_ranges(
        data_a,
        data_b,
        max_byte_ranges=max_byte_ranges,
        context_bytes=context_bytes,
    )

    text_diff_lines: list[str] = []
    if not identical and len(data_a) < 2 * 1024 * 1024 and len(data_b) < 2 * 1024 * 1024:
        if _looks_like_text(data_a) and _looks_like_text(data_b):
            ta = _decode_text(data_a).splitlines()
            tb = _decode_text(data_b).splitlines()
            text_diff_lines = list(
                difflib.unified_diff(ta, tb, fromfile=pa.name, tofile=pb.name, lineterm="")
            )[:120]

    # Structural diff
    tri_a = triage_artifact(pa)
    tri_b = triage_artifact(pb)
    str_a = extract_strings_and_iocs(pa, min_length=5, max_strings=2000, include_crypto=True)
    str_b = extract_strings_and_iocs(pb, min_length=5, max_strings=2000, include_crypto=True)
    exp_a = audit_exposure(pa)
    exp_b = audit_exposure(pb)

    imp_a = _flatten_imports(tri_a)
    imp_b = _flatten_imports(tri_b)
    exps_a = set(tri_a["details"].get("exports") or []) if tri_a["kind"] == "pe" else set()
    exps_b = set(tri_b["details"].get("exports") or []) if tri_b["kind"] == "pe" else set()

    svals_a = {s["value"] for s in str_a["strings"]}
    svals_b = {s["value"] for s in str_b["strings"]}
    crypto_a = {c["algorithm"] for c in str_a.get("crypto_constants", [])}
    crypto_b = {c["algorithm"] for c in str_b.get("crypto_constants", [])}
    caps_a = {c["id"] for c in tri_a.get("capabilities", [])}
    caps_b = {c["id"] for c in tri_b.get("capabilities", [])}

    ioc_added: dict[str, list[str]] = {}
    ioc_removed: dict[str, list[str]] = {}
    for bucket in str_a["iocs"]:
        sa = set(str_a["iocs"][bucket])
        sb = set(str_b["iocs"][bucket])
        if sb - sa:
            ioc_added[bucket] = sorted(sb - sa)[:20]
        if sa - sb:
            ioc_removed[bucket] = sorted(sa - sb)[:20]

    return {
        "target_a": str(pa),
        "target_b": str(pb),
        "sha256_a": hashes_a["sha256"],
        "sha256_b": hashes_b["sha256"],
        "size_a": len(data_a),
        "size_b": len(data_b),
        "size_delta": len(data_b) - len(data_a),
        "identical": identical,
        "similarity_ratio": similarity,
        "byte_diff_range_count": len(byte_ranges),
        "byte_diff_ranges": byte_ranges,
        "text_unified_diff_lines": text_diff_lines,
        "kind_a": tri_a["kind"],
        "kind_b": tri_b["kind"],
        "sections_changed": _diff_sections(tri_a, tri_b),
        "imports_added": sorted(imp_b - imp_a)[:60],
        "imports_removed": sorted(imp_a - imp_b)[:60],
        "exports_added": sorted(exps_b - exps_a)[:60],
        "exports_removed": sorted(exps_a - exps_b)[:60],
        "strings_added": sorted(svals_b - svals_a)[:60],
        "strings_removed": sorted(svals_a - svals_b)[:60],
        "iocs_added": ioc_added,
        "iocs_removed": ioc_removed,
        "crypto_added": sorted(crypto_b - crypto_a),
        "crypto_removed": sorted(crypto_a - crypto_b),
        "capabilities_added": sorted(caps_b - caps_a),
        "capabilities_removed": sorted(caps_a - caps_b),
        "exposure_score_a": exp_a["exposure_score"],
        "exposure_score_b": exp_b["exposure_score"],
        "exposure_delta": exp_b["exposure_score"] - exp_a["exposure_score"],
        "hardening_grade_a": exp_a["hardening_grade"],
        "hardening_grade_b": exp_b["hardening_grade"],
    }
