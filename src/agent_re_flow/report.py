"""Zero-CDN offline interactive HTML+SVG RE Dossier, Markdown, and IDA-NO-MCP-style AI workspace report generator."""

from __future__ import annotations

import html
import json
import math
import time
from pathlib import Path
from typing import Any

from agent_re_flow import __version__
from agent_re_flow.binary_parser import triage_artifact
from agent_re_flow.deobfuscate import deobfuscate_artifact
from agent_re_flow.disasm_bridge import disassemble_binary
from agent_re_flow.exposure_audit import audit_exposure
from agent_re_flow.firmware import analyze_firmware
from agent_re_flow.firmware_mmio import analyze_firmware_mmio
from agent_re_flow.ledger import EvidenceLedger
from agent_re_flow.protocol import infer_protocol
from agent_re_flow.strings_crypto import extract_strings_and_iocs

_SARIF_LEVEL_MAP = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def _defang_html(text: Any) -> str:
    """HTML-escape text and defang raw http(s) schemes so offline HTML dossiers stay click-safe & zero-URL."""
    raw = str(text or "")
    defanged = raw.replace("https://", "hxxps://").replace("http://", "hxxp://")
    return html.escape(defanged, quote=True)


def _render_section_memory_map_svg(
    triage: dict[str, Any],
    fw: dict[str, Any],
) -> str:
    """Render an inline zero-CDN SVG proportional section / memory map."""
    details = triage.get("details") or {}
    kind = str(triage.get("kind", "raw_binary"))
    segments: list[dict[str, Any]] = []

    if kind == "pe" and details.get("sections"):
        for s in details["sections"][:24]:
            sz = max(1, int(s.get("raw_size") or s.get("virtual_size") or 1))
            perms = str(s.get("permissions", "-"))
            ent = float(s.get("entropy", 0.0) or 0.0)
            if s.get("rwx"):
                color, role = "#dc2626", "RWX"
            elif ent >= 7.2:
                color, role = "#d97706", "High-Entropy"
            elif "X" in perms:
                color, role = "#2563eb", "Code(X)"
            elif "W" in perms:
                color, role = "#7c3aed", "Data(RW)"
            else:
                color, role = "#0d9488", "ROData"
            segments.append(
                {
                    "label": str(s.get("name") or "?"),
                    "size": sz,
                    "meta": f"VA={hex(int(s.get('virtual_address', 0)))} size={sz}B perms={perms} ent={ent:.2f}",
                    "color": color,
                    "role": role,
                }
            )
    elif kind == "elf" and details.get("sections"):
        for s in details["sections"]:
            sz = int(s.get("size", 0) or 0)
            name = str(s.get("name") or "")
            if sz <= 0 or not name:
                continue
            perms = str(s.get("permissions", "-"))
            ent = float(s.get("entropy", 0.0) or 0.0)
            if name.startswith(".debug") or name == ".symtab":
                color, role = "#d97706", "Debug/Sym"
            elif "X" in perms:
                color, role = "#2563eb", "Code(X)"
            elif "W" in perms:
                color, role = "#7c3aed", "Data(W)"
            else:
                color, role = "#0d9488", "Alloc/Meta"
            segments.append(
                {
                    "label": name,
                    "size": sz,
                    "meta": f"addr={s.get('address', '0x0')} size={sz}B perms={perms} ent={ent:.2f}",
                    "color": color,
                    "role": role,
                }
            )
            if len(segments) >= 24:
                break
    elif kind == "wasm" and details.get("sections"):
        for s in details["sections"][:24]:
            sz = max(1, int(s.get("size", 1) or 1))
            sname = str(s.get("custom_name") or s.get("name") or "sec")
            if s.get("id") == 0:
                color, role = "#d97706", "Custom/Debug"
            elif sname in ("code", "function"):
                color, role = "#2563eb", "Code"
            elif sname in ("import", "export"):
                color, role = "#7c3aed", "Interface"
            else:
                color, role = "#0d9488", "Metadata"
            segments.append(
                {
                    "label": sname,
                    "size": sz,
                    "meta": f"id={s.get('id')} size={sz}B",
                    "color": color,
                    "role": role,
                }
            )
    elif fw.get("esp_idf", {}).get("partitions"):
        for p in fw["esp_idf"]["partitions"][:16]:
            sz = max(1, int(p.get("size_bytes", 1) or 1))
            ptype = str(p.get("type", "data"))
            color = "#2563eb" if ptype == "app" else "#0d9488"
            segments.append(
                {
                    "label": str(p.get("name", "part")),
                    "size": sz,
                    "meta": f"flash={p.get('flash_offset')} size={sz}B type={ptype}/{p.get('subtype')}",
                    "color": color,
                    "role": ptype.upper(),
                }
            )
    elif fw.get("entropy_profile"):
        # Group adjacent blocks with same classification into clean memory regions
        for blk in fw["entropy_profile"]:
            cls = str(blk.get("classification", "sparse_or_strings"))
            sz = max(1, int(blk.get("size", 1) or 1))
            if segments and segments[-1]["role"] == cls:
                segments[-1]["size"] += sz
                segments[-1]["meta"] = f"{segments[-1]['start']}.. size={segments[-1]['size']}B ({cls})"
            else:
                cmap = {
                    "compressed_or_encrypted": "#dc2626",
                    "code_or_structured_data": "#2563eb",
                    "sparse_or_strings": "#0d9488",
                    "erased_or_zero_padding": "#94a3b8",
                }
                lbl_map = {
                    "compressed_or_encrypted": "High-Ent",
                    "code_or_structured_data": "Code/Struct",
                    "sparse_or_strings": "Strings/Data",
                    "erased_or_zero_padding": "Pad/Erased",
                }
                segments.append(
                    {
                        "label": lbl_map.get(cls, cls),
                        "size": sz,
                        "start": blk.get("offset_hex", "0x0"),
                        "meta": f"{blk.get('offset_hex', '0x0')} size={sz}B ({cls})",
                        "color": cmap.get(cls, "#64748b"),
                        "role": cls,
                    }
                )

    if not segments:
        return (
            '<svg viewBox="0 0 760 72" width="100%" height="72" xmlns="http://www.w3.org/2000/svg">'
            '<rect width="760" height="72" fill="#f8fafc" rx="8" stroke="#e2e8f0"/>'
            '<text x="16" y="40" fill="#64748b" font-size="12" font-family="ui-monospace,monospace">'
            "No section or memory regions available for this artifact.</text></svg>"
        )

    w, h = 760, 118
    pad_x = 18
    bar_y, bar_h = 26, 42
    usable_w = w - 2 * pad_x
    total_sz = sum(s["size"] for s in segments) or 1

    # Give each segment a readable minimum width while remaining proportional
    raw_widths = [max(16.0, (s["size"] / total_sz) * usable_w) for s in segments]
    scale = usable_w / sum(raw_widths)
    widths = [rw * scale for rw in raw_widths]

    rects: list[str] = []
    cur_x = float(pad_x)
    for seg, sw in zip(segments, widths, strict=False):
        lbl = seg["label"]
        show_txt = sw >= 42
        short_lbl = lbl[: max(3, int(sw // 7.5))]
        rects.append(
            f'<g><rect x="{cur_x:.1f}" y="{bar_y}" width="{max(1.0, sw - 1.5):.1f}" height="{bar_h}" '
            f'fill="{seg["color"]}" rx="4" opacity="0.92">'
            f'<title>{_defang_html(lbl)} [{_defang_html(seg["role"])}] — {_defang_html(seg["meta"])}</title></rect>'
            + (
                f'<text x="{cur_x + sw / 2:.1f}" y="{bar_y + 25}" text-anchor="middle" fill="#ffffff" '
                f'font-size="10.5" font-weight="600" font-family="ui-monospace,monospace">{_defang_html(short_lbl)}</text>'
                if show_txt
                else ""
            )
            + "</g>"
        )
        cur_x += sw

    # Compact legend chips at bottom
    seen_roles: list[tuple[str, str]] = []
    for seg in segments:
        pair = (seg["role"], seg["color"])
        if pair not in seen_roles:
            seen_roles.append(pair)
    legend_svg: list[str] = []
    lx = float(pad_x)
    for role, color in seen_roles[:6]:
        legend_svg.append(
            f'<rect x="{lx:.1f}" y="84" width="10" height="10" rx="2" fill="{color}"/>'
            f'<text x="{lx + 14:.1f}" y="93" fill="#475569" font-size="10.5" font-family="system-ui,sans-serif">{_defang_html(role)}</text>'
        )
        lx += 116.0

    return (
        f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" xmlns="http://www.w3.org/2000/svg" '
        'role="img" aria-label="Section and Memory Map">'
        f'<rect width="{w}" height="{h}" fill="#f8fafc" rx="8" stroke="#e2e8f0"/>'
        f'<text x="{pad_x}" y="17" fill="#334155" font-size="11" font-weight="600" font-family="ui-monospace,monospace">'
        f"MEMORY / SECTION LAYOUT ({len(segments)} segments · {total_sz:,} B mapped)</text>"
        + "".join(rects)
        + "".join(legend_svg)
        + "</svg>"
    )


def _render_entropy_svg(entropy_profile: list[dict[str, Any]]) -> str:
    """Render an inline zero-CDN SVG sliding-window Shannon entropy sparkline + bar chart."""
    if not entropy_profile:
        return (
            '<svg viewBox="0 0 760 80" width="100%" height="80" xmlns="http://www.w3.org/2000/svg">'
            '<rect width="760" height="80" fill="#f8fafc" rx="8" stroke="#e2e8f0"/>'
            '<text x="16" y="44" fill="#64748b" font-size="12">No entropy profile blocks available.</text></svg>'
        )

    w, h = 760, 196
    pad_l, pad_r, pad_t, pad_b = 46, 18, 26, 30
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b
    n = len(entropy_profile)
    step = plot_w / max(1, n)
    bar_w = max(2.0, step)

    ent_vals = [float(b["entropy"]) for b in entropy_profile]
    min_e, max_e, avg_e = min(ent_vals), max(ent_vals), sum(ent_vals) / len(ent_vals)

    bars: list[str] = []
    pts: list[tuple[float, float]] = []
    for i, blk in enumerate(entropy_profile):
        ent = float(blk["entropy"])
        bh = (ent / 8.0) * plot_h
        x = pad_l + i * step
        y = pad_t + plot_h - bh
        cx = x + step / 2.0
        pts.append((cx, y))
        color = "#fca5a5" if ent >= 7.3 else ("#93c5fd" if ent >= 4.2 else "#cbd5e1")
        bars.append(
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{max(1.4, bar_w - 0.8):.1f}" height="{bh:.1f}" fill="{color}" rx="1" opacity="0.65">'
            f'<title>{_defang_html(blk["offset_hex"])}: entropy={ent:.2f} ({_defang_html(blk["classification"])})</title></rect>'
        )

    polyline_pts = " ".join(f"{px:.1f},{py:.1f}" for px, py in pts)
    area_pts = (
        f"{pts[0][0]:.1f},{pad_t + plot_h:.1f} "
        + polyline_pts
        + f" {pts[-1][0]:.1f},{pad_t + plot_h:.1f}"
    )

    y_73 = pad_t + plot_h * (1.0 - 7.3 / 8.0)
    y_42 = pad_t + plot_h * (1.0 - 4.2 / 8.0)

    return (
        f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" xmlns="http://www.w3.org/2000/svg" '
        'role="img" aria-label="Shannon Entropy Sparkline">'
        f'<rect width="{w}" height="{h}" fill="#f8fafc" rx="8" stroke="#e2e8f0"/>'
        f'<text x="{pad_l}" y="16" fill="#334155" font-size="10.5" font-weight="600" font-family="ui-monospace,monospace">'
        f"ENTROPY SPARKLINE · min={min_e:.2f} · avg={avg_e:.2f} · peak={max_e:.2f} bits/byte</text>"
        f'<line x1="{pad_l}" y1="{y_73:.1f}" x2="{w - pad_r}" y2="{y_73:.1f}" stroke="#ef4444" stroke-dasharray="4 4" stroke-width="1"/>'
        f'<line x1="{pad_l}" y1="{y_42:.1f}" x2="{w - pad_r}" y2="{y_42:.1f}" stroke="#94a3b8" stroke-dasharray="2 4" stroke-width="1"/>'
        f'<text x="{pad_l + 4}" y="{y_73 - 3:.1f}" fill="#b91c1c" font-size="9.5" font-family="ui-monospace,monospace">7.3 packed/encrypted threshold</text>'
        f'<text x="8" y="{pad_t + 8}" fill="#475569" font-size="10" font-family="ui-monospace,monospace">8.0</text>'
        f'<text x="8" y="{y_42 + 3:.1f}" fill="#64748b" font-size="10" font-family="ui-monospace,monospace">4.2</text>'
        f'<text x="8" y="{pad_t + plot_h}" fill="#475569" font-size="10" font-family="ui-monospace,monospace">0.0</text>'
        + "".join(bars)
        + f'<polygon points="{area_pts}" fill="#2563eb" opacity="0.12"/>'
        + f'<polyline points="{polyline_pts}" fill="none" stroke="#1d4ed8" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>'
        + f'<text x="{pad_l}" y="{h - 9}" fill="#475569" font-size="10" font-family="ui-monospace,monospace">0x0</text>'
        + f'<text x="{w - pad_r - 78}" y="{h - 9}" fill="#475569" font-size="10" font-family="ui-monospace,monospace">{_defang_html(entropy_profile[-1]["offset_hex"])}</text>'
        + "</svg>"
    )


def _render_exposure_gauge_svg(score: int, grade: str) -> str:
    """Render an inline zero-CDN SVG semi-circular radial gauge for blue-team exposure score (0-100)."""
    clamped = max(0, min(100, int(score)))
    color = "#16a34a" if clamped <= 20 else ("#2563eb" if clamped <= 35 else ("#d97706" if clamped <= 60 else "#dc2626"))
    cx, cy, r = 110.0, 102.0, 76.0
    arc_len = math.pi * r
    dash_val = (clamped / 100.0) * arc_len
    return (
        '<svg viewBox="0 0 220 132" width="220" height="132" xmlns="http://www.w3.org/2000/svg" '
        'role="img" aria-label="Blue-Team Exposure Score Gauge">'
        '<rect width="220" height="132" fill="#f8fafc" rx="10" stroke="#e2e8f0"/>'
        f'<path d="M {cx - r:.1f} {cy:.1f} A {r:.1f} {r:.1f} 0 0 1 {cx + r:.1f} {cy:.1f}" '
        'fill="none" stroke="#e2e8f0" stroke-width="14" stroke-linecap="round"/>'
        f'<path d="M {cx - r:.1f} {cy:.1f} A {r:.1f} {r:.1f} 0 0 1 {cx + r:.1f} {cy:.1f}" '
        f'fill="none" stroke="{color}" stroke-width="14" stroke-linecap="round" '
        f'stroke-dasharray="{dash_val:.2f} {arc_len:.2f}"/>'
        f'<text x="{cx:.1f}" y="76" text-anchor="middle" fill="{color}" font-size="30" font-weight="800" font-family="ui-monospace,monospace">{_defang_html(grade)}</text>'
        f'<text x="{cx:.1f}" y="99" text-anchor="middle" fill="#0f172a" font-size="14" font-weight="700" font-family="ui-monospace,monospace">{clamped}/100</text>'
        f'<text x="{cx:.1f}" y="118" text-anchor="middle" fill="#64748b" font-size="10" font-family="system-ui,sans-serif">EXPOSURE SCORE</text>'
        "</svg>"
    )


def _render_protocol_svg(proto: dict[str, Any]) -> str:
    """Render an inline SVG byte-slot diagram for inferred protocol field layout & CRC."""
    fields = proto.get("field_layout") or []
    if not fields:
        return ""
    shown = fields[:32]
    n = len(shown)
    w, h = 760, 128
    pad_x = 18
    usable_w = w - 2 * pad_x
    slot_w = usable_w / max(1, n)
    slots: list[str] = []

    for i, f in enumerate(shown):
        role = str(f.get("role", "payload"))
        if role.startswith("checksum"):
            color, short = "#dc2626", "CRC"
        elif role.startswith("constant"):
            color, short = "#475569", role[len("constant(") : -1]
        elif role.startswith("counter"):
            color, short = "#2563eb", "SEQ"
        elif role == "length_field":
            color, short = "#7c3aed", "LEN"
        elif role == "enum_or_opcode":
            color, short = "#d97706", "OP"
        else:
            color, short = "#0d9488", "DATA"
        x = pad_x + i * slot_w
        sample_txt = ", ".join(f.get("sample_values", [])[:4])
        slots.append(
            f'<g><rect x="{x:.1f}" y="30" width="{max(6.0, slot_w - 2.0):.1f}" height="46" rx="4" fill="{color}">'
            f'<title>Byte {f["byte_index"]}: {_defang_html(role)} (samples: {_defang_html(sample_txt)})</title></rect>'
            f'<text x="{x + slot_w / 2:.1f}" y="47" text-anchor="middle" fill="#e2e8f0" font-size="9" font-family="ui-monospace,monospace">B{f["byte_index"]}</text>'
            + (
                f'<text x="{x + slot_w / 2:.1f}" y="66" text-anchor="middle" fill="#ffffff" font-size="10" font-weight="700" font-family="ui-monospace,monospace">{_defang_html(short[:6])}</text>'
                if slot_w >= 26
                else ""
            )
            + "</g>"
        )

    best = proto.get("best_checksum") or {}
    crc_summary = (
        f"CRC: {best.get('algorithm')} ({float(best.get('match_rate', 0)) * 100:.0f}% · {best.get('placement')})"
        if best
        else "CRC: none matched >=80%"
    )
    legend = [
        ("#475569", "Constant/Preamble"),
        ("#2563eb", "Counter"),
        ("#7c3aed", "Length"),
        ("#d97706", "Opcode/Enum"),
        ("#0d9488", "Payload"),
        ("#dc2626", "Checksum/CRC"),
    ]
    leg_svg = []
    lx = float(pad_x)
    for col, txt in legend:
        leg_svg.append(
            f'<rect x="{lx:.1f}" y="94" width="10" height="10" rx="2" fill="{col}"/>'
            f'<text x="{lx + 14:.1f}" y="103" fill="#475569" font-size="10" font-family="system-ui,sans-serif">{txt}</text>'
        )
        lx += 118.0

    return (
        f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" xmlns="http://www.w3.org/2000/svg" '
        'role="img" aria-label="Protocol Field Layout and CRC Diagram">'
        f'<rect width="{w}" height="{h}" fill="#f8fafc" rx="8" stroke="#e2e8f0"/>'
        f'<text x="{pad_x}" y="19" fill="#334155" font-size="11" font-weight="600" font-family="ui-monospace,monospace">'
        f"FRAME LAYOUT ({proto.get('frame_count', 0)} frames · {proto.get('min_length', 0)}..{proto.get('max_length', 0)} B · {_defang_html(crc_summary)})</text>"
        + "".join(slots)
        + "".join(leg_svg)
        + "</svg>"
    )


def _find_protocol_evidence(
    target: str | Path,
    triage: dict[str, Any],
    workspace: str | Path | None,
    protocol_evidence: dict[str, Any] | None,
) -> dict[str, Any] | None:
    if protocol_evidence is not None:
        return protocol_evidence

    if triage.get("kind") in ("pcap", "pcapng"):
        try:
            return infer_protocol(target)
        except Exception:
            pass

    if workspace is not None:
        events_p = EvidenceLedger(workspace).events_path
        if events_p.is_file():
            try:
                lines = events_p.read_text(encoding="utf-8", errors="replace").splitlines()
                for raw in reversed(lines[-50:]):
                    ev = json.loads(raw)
                    if ev.get("tool") in ("protocol", "infer_protocol") and isinstance(ev.get("data"), dict):
                        if "field_layout" in ev["data"]:
                            return ev["data"]
            except Exception:
                pass
    return None


def _find_ledger_tool_data(
    workspace: str | Path | None,
    tool_names: tuple[str, ...],
    required_key: str,
) -> dict[str, Any] | None:
    if workspace is None:
        return None
    events_p = EvidenceLedger(workspace).events_path
    if not events_p.is_file():
        return None
    try:
        lines = events_p.read_text(encoding="utf-8", errors="replace").splitlines()
        for raw in reversed(lines[-80:]):
            ev = json.loads(raw)
            if ev.get("tool") in tool_names and isinstance(ev.get("data"), dict):
                if required_key in ev["data"]:
                    return ev["data"]
    except Exception:
        return None
    return None


def _render_mmio_map_svg(mmio: dict[str, Any]) -> str:
    """Render an inline zero-CDN SVG MCU peripheral MMIO cross-reference bar chart."""
    periphs = mmio.get("peripherals") or []
    if not periphs:
        return ""
    shown = periphs[:14]
    cat_colors = {
        "uart": "#2563eb",
        "spi": "#7c3aed",
        "i2c": "#0891b2",
        "can": "#dc2626",
        "ethernet": "#db2777",
        "usb": "#4f46e5",
        "gpio": "#16a34a",
        "dma": "#d97706",
        "timer": "#0d9488",
        "watchdog": "#b91c1c",
        "flash": "#ea580c",
        "clock": "#334155",
        "crypto": "#9333ea",
        "core": "#475569",
    }
    row_h = 24
    pad_l, pad_r, pad_t, pad_b = 112, 160, 32, 16
    w = 760
    h = pad_t + len(shown) * row_h + pad_b
    bar_max_w = w - pad_l - pad_r
    max_refs = max(int(p.get("reference_count", 1)) for p in shown) or 1

    rows: list[str] = []
    for idx, per in enumerate(shown):
        y = pad_t + idx * row_h
        refs = int(per.get("reference_count", 1))
        bw = max(14.0, (refs / max_refs) * bar_max_w)
        cat = str(per.get("category", "peripheral"))
        col = cat_colors.get(cat, "#64748b")
        regs = [r["name"] for r in (per.get("registers") or [])[:4]]
        reg_lbl = ", ".join(regs) if regs else str(per.get("base_address", ""))
        rows.append(
            f'<g>'
            f'<text x="{pad_l - 8}" y="{y + 15}" text-anchor="end" fill="#0f172a" font-size="11" font-weight="700" font-family="ui-monospace,monospace">{_defang_html(per["name"])}</text>'
            f'<rect x="{pad_l}" y="{y + 4}" width="{bw:.1f}" height="15" rx="3" fill="{col}" opacity="0.9">'
            f'<title>{_defang_html(per["name"])} @ {_defang_html(per["base_address"])} ({_defang_html(cat)}/{_defang_html(per["bus"])}) — {refs} ref(s)</title></rect>'
            f'<text x="{pad_l + bw + 7:.1f}" y="{y + 15}" fill="#334155" font-size="10" font-family="ui-monospace,monospace">{refs}x · {_defang_html(reg_lbl[:24])}</text>'
            f'</g>'
        )

    title = (
        f"MCU MMIO PERIPHERAL MAP ({mmio.get('mcu_profile', 'auto')} · "
        f"{len(periphs)} peripheral(s) · {int(mmio.get('scan_stats', {}).get('registers_resolved', 0))} reg(s))"
    )
    return (
        f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" xmlns="http://www.w3.org/2000/svg" '
        'role="img" aria-label="MCU Peripheral MMIO Cross-Reference Map">'
        f'<rect width="{w}" height="{h}" fill="#f8fafc" rx="8" stroke="#e2e8f0"/>'
        f'<text x="16" y="20" fill="#334155" font-size="11" font-weight="600" font-family="ui-monospace,monospace">{_defang_html(title)}</text>'
        + "".join(rows)
        + "</svg>"
    )


def _write_ai_workspace_pack(
    pack_dir: Path,
    target_path: str | Path,
    triage: dict[str, Any],
    strings_full: dict[str, Any],
    exposure: dict[str, Any],
    fw: dict[str, Any],
    verified_facts: list[dict[str, Any]],
    open_unknowns: list[dict[str, Any]],
    mmio: dict[str, Any] | None = None,
    deob: dict[str, Any] | None = None,
) -> str:
    """Create a grep-friendly IDA-NO-MCP-style text/JSON workspace for fast AI IDE exploration."""
    pack_dir.mkdir(parents=True, exist_ok=True)
    toolchains = triage.get("toolchains", [])
    capabilities = triage.get("capabilities", [])

    # strings.txt (up to 2,000 entries, one per line)
    s_lines = [
        f"{s['offset']}\t{s['encoding']}\t{s['value']}"
        for s in strings_full["strings"][:2000]
    ]
    (pack_dir / "strings.txt").write_text("\n".join(s_lines) + "\n", encoding="utf-8")

    # imports_exports.json
    imp_exp = {
        "target": triage["target"],
        "kind": triage["kind"],
        "imports": triage["details"].get("imports", {}),
        "exports": triage["details"].get("exports", []),
        "needed_libraries": triage["details"].get("needed_libraries", []),
    }
    (pack_dir / "imports_exports.json").write_text(json.dumps(imp_exp, indent=2, ensure_ascii=False), encoding="utf-8")

    # capabilities.json
    cap_payload = {
        "toolchains": toolchains,
        "capabilities": capabilities,
        "rtos_middleware": fw.get("rtos_middleware", []),
        "crypto_constants": strings_full.get("crypto_constants", []),
    }
    (pack_dir / "capabilities.json").write_text(json.dumps(cap_payload, indent=2, ensure_ascii=False), encoding="utf-8")

    has_mmio = bool(mmio and mmio.get("peripherals"))
    if has_mmio:
        (pack_dir / "mmio_peripherals.json").write_text(json.dumps(mmio, indent=2, ensure_ascii=False), encoding="utf-8")

    has_deob = bool(deob and int(deob.get("summary", {}).get("total_unmasked_findings", 0)) > 0)
    if has_deob:
        (pack_dir / "deobfuscation.json").write_text(json.dumps(deob, indent=2, ensure_ascii=False), encoding="utf-8")

    # disasm_summary.asm (only if native PE/ELF and local objdump works)
    has_disasm = False
    if triage["kind"] in ("pe", "elf"):
        try:
            da = disassemble_binary(target_path, max_lines=400)
            if da.get("ok") and da.get("disassembly"):
                (pack_dir / "disasm_summary.asm").write_text(da["disassembly"] + "\n", encoding="utf-8")
                has_disasm = True
        except Exception:
            has_disasm = False

    # INDEX.md
    idx_lines = [
        f"# AI Analysis Index — `{triage['file_name']}`",
        "",
        f"- **Kind**: `{triage['kind']}`",
        f"- **SHA-256**: `{triage['hashes']['sha256']}`",
        f"- **Size**: `{triage['size_bytes']:,}` B",
        f"- **Exposure**: `{exposure['hardening_grade']}` (`{exposure['exposure_score']}/100`)",
        f"- **Sections**: `{len(triage['details'].get('sections', []))}`",
        f"- **Imports (PE DLLs / ELF libs)**: `{triage['details'].get('import_dll_count', len(triage['details'].get('needed_libraries', [])))}`",
        f"- **Exports**: `{triage['details'].get('export_count', len(triage['details'].get('exports', [])))}`",
        f"- **Crypto Hits**: `{len(strings_full.get('crypto_constants', []))}`",
        f"- **Strings Dumped**: `{len(s_lines)}` (`strings.txt`)",
        f"- **MCU MMIO Peripherals**: `{len(mmio['peripherals']) if has_mmio and mmio else 0}` (`{'mmio_peripherals.json' if has_mmio else 'none'}`)",
        f"- **Deobfuscation / Crypto Hits**: `{deob['summary']['total_unmasked_findings'] if has_deob and deob else 0}` (`{'deobfuscation.json' if has_deob else 'none'}`)",
        f"- **Disassembly Summary**: `{'disasm_summary.asm' if has_disasm else 'unavailable'}`",
    ]
    (pack_dir / "INDEX.md").write_text("\n".join(idx_lines) + "\n", encoding="utf-8")

    # AGENTS.md
    tc_summary = ", ".join(t["name"] for t in toolchains) or "none detected"
    cap_summary = ", ".join(c["id"] for c in capabilities) or "none detected"
    agents_lines = [
        f"# Target Brief: `{triage['file_name']}`",
        "",
        f"- **SHA-256**: `{triage['hashes']['sha256']}`",
        f"- **Kind / Arch**: `{triage['kind']}` / `{fw['inferred_architecture']}`",
        f"- **Toolchains & Packers**: {tc_summary}",
        f"- **Capabilities**: {cap_summary}",
        "",
        "## Recommended Local Queries",
        "- Search strings: `rg -i \"<keyword>\" strings.txt`",
        "- Inspect imports/exports: read `imports_exports.json`",
        "- Review capabilities/crypto: read `capabilities.json`",
    ]
    if has_mmio:
        agents_lines.append("- Review MCU MMIO peripherals & registers: read `mmio_peripherals.json`")
    if has_deob:
        agents_lines.append("- Review XOR/stack-strings/encoded payloads & crypto tables: read `deobfuscation.json`")
    if has_disasm:
        agents_lines.append("- Scan entry disassembly: read `disasm_summary.asm`")
    if verified_facts:
        agents_lines.extend(["", "## Verified Facts"])
        for vf in verified_facts[-15:]:
            agents_lines.append(f"- `{vf.get('claim_type', 'fact')}({vf.get('expected', vf.get('statement', ''))})`")
    agents_lines.extend(["", "## Explicit Unknowns"])
    if open_unknowns:
        for u in open_unknowns[-10:]:
            agents_lines.append(f"- **{u.get('topic', 'unknown')}**: {u.get('detail', '')}")
    else:
        agents_lines.append("- Static analysis only; dynamic runtime behavior remains unverified.")
    (pack_dir / "AGENTS.md").write_text("\n".join(agents_lines) + "\n", encoding="utf-8")

    return str(pack_dir)


def generate_investigation_report(
    target: str | Path,
    out_dir: str | Path,
    *,
    workspace: str | Path | None = None,
    ai_pack: bool = False,
    protocol_evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate Markdown, zero-CDN interactive HTML+SVG dossier, JSON bundle, and optional AI workspace pack."""
    triage = triage_artifact(target)
    strings = extract_strings_and_iocs(
        target,
        min_length=5,
        max_strings=2000 if ai_pack else 100,
        include_crypto=True,
    )
    exposure = audit_exposure(target)
    fw = analyze_firmware(target)
    proto = _find_protocol_evidence(target, triage, workspace, protocol_evidence)

    mmio = _find_ledger_tool_data(workspace, ("firmware-mmio", "firmware_mmio"), "peripherals")
    if mmio is None and triage.get("kind") in (
        "firmware_bin",
        "firmware_hex",
        "firmware_srec",
        "firmware_uf2",
        "elf",
        "raw_binary",
    ):
        try:
            cand_mmio = analyze_firmware_mmio(target)
            if cand_mmio.get("peripherals"):
                mmio = cand_mmio
        except Exception:
            mmio = None

    deob = _find_ledger_tool_data(workspace, ("deobfuscate", "deobfuscate_artifact"), "crypto_artifacts")
    if deob is None:
        try:
            deob = deobfuscate_artifact(target, max_hits=30)
        except Exception:
            deob = None

    verified_facts: list[dict[str, Any]] = []
    hypotheses: list[dict[str, Any]] = []
    annotations: list[dict[str, Any]] = []
    open_unknowns: list[dict[str, Any]] = []
    if workspace is not None:
        ledger = EvidenceLedger(workspace)
        if ledger.summary_path.is_file():
            summary = ledger.load_summary()
            claims = summary.get("claims", [])
            kg = summary.get("knowledge", {})
            verified_facts = [c for c in claims if c.get("status") == "VERIFIED"]
            hypotheses = [c for c in claims if c.get("status") == "REFUTED"] + [
                h for h in kg.get("hypotheses", []) if h.get("status") != "REFUTED"
            ]
            annotations = list(kg.get("annotations", []))
            open_unknowns = list(kg.get("unknowns", []))

    out = Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    stem = Path(triage["file_name"]).stem
    md_path = out / f"{stem}_re_report.md"
    html_path = out / f"{stem}_re_report.html"
    json_path = out / f"{stem}_re_evidence.json"

    toolchains = triage.get("toolchains", [])
    capabilities = triage.get("capabilities", [])

    ts = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    bundle: dict[str, Any] = {
        "agent_re_flow_version": __version__,
        "generated_utc": ts,
        "triage": triage,
        "toolchains": toolchains,
        "capabilities": capabilities,
        "strings_summary": {
            "total_unique_strings": strings["total_unique_strings"],
            "ioc_counts": strings["ioc_counts"],
            "iocs": strings["iocs"],
            "crypto_constants": strings.get("crypto_constants", []),
        },
        "firmware": {
            "inferred_architecture": fw["inferred_architecture"],
            "cortex_m_vector_table": fw["cortex_m_vector_table"],
            "esp_idf": fw["esp_idf"],
            "rtos_middleware": fw.get("rtos_middleware", []),
            "embedded_signatures": fw["embedded_signatures"][:30],
            "mmio_peripheral_hints": fw["mmio_peripheral_hints"],
            "mmio_cross_reference": mmio,
        },
        "deobfuscation": deob,
        "protocol": proto,
        "exposure": exposure,
        "knowledge_graph": {
            "verified_facts": verified_facts[-30:],
            "hypotheses": hypotheses[-30:],
            "annotations": annotations[-50:],
            "open_unknowns": open_unknowns[-30:],
        },
        "verified_facts": verified_facts[-30:],
        "unknowns_and_limits": [
            "Static deterministic analysis only; runtime-decrypted payloads or dynamic reflection require Frida/GDB/x64dbg/REA dynamic sessions.",
            "Heuristic MMIO and crypto constant hits confirm byte signatures, not necessarily reachable runtime call paths.",
            *[f"{u.get('topic', 'unknown')}: {u.get('detail', '')}" for u in open_unknowns[-10:]],
        ],
    }
    json_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")

    # ------------------------------------------------------------------
    # Markdown Report
    # ------------------------------------------------------------------
    findings_md = "\n".join(
        f"- **[{f['severity'].upper()}] `{f['code']}`** (+{f['points']}): {f['title']} — *Remediation:* {f['remediation']}"
        for f in exposure["findings"]
    ) or "- No high-risk exposure flags triggered in static pass."

    crypto_md = "\n".join(
        f"- `{c['algorithm']}`: {c['description']} @ `{', '.join(c['offsets'][:4])}`"
        for c in strings.get("crypto_constants", [])
    ) or "- None detected."

    tc_md = "\n".join(
        f"- **{t['name']}** (`{t['category']}`, confidence=`{t['confidence']}`): {', '.join(t['evidence'][:4])}"
        for t in toolchains
    ) or "- None detected."

    cap_md = "\n".join(
        f"- **`{c['id']}`**: {c['summary']} — evidence: `{', '.join(c['evidence'][:4])}`"
        for c in capabilities
    ) or "- None detected."

    proto_md = ""
    if proto:
        best = proto.get("best_checksum") or {}
        proto_md = (
            "\n## Protocol Inference Summary\n\n"
            f"- **Frames**: `{proto.get('frame_count', 0)}` · **Length**: `{proto.get('min_length', 0)}..{proto.get('max_length', 0)}` B\n"
            f"- **Common Prefix**: `{proto.get('common_prefix_hex') or 'none'}`\n"
            f"- **Best Checksum**: `{best.get('algorithm', 'none')}` "
            f"(`{float(best.get('match_rate', 0)) * 100:.1f}%`, `{best.get('placement', 'n/a')}`)\n"
        )

    mmio_md = ""
    if mmio and mmio.get("peripherals"):
        mmio_rows_md = "\n".join(
            f"- **`{p['name']}`** (`{p['base_address']}`, `{p['bus']}/{p['category']}`, {p['reference_count']} refs)"
            + (
                f" — regs: `{', '.join(r['name'] for r in p.get('registers', [])[:6])}`"
                if p.get("registers")
                else ""
            )
            for p in mmio["peripherals"][:16]
        )
        mmio_md = (
            f"\n### MCU Peripheral MMIO Cross-References (`{mmio.get('mcu_profile')}`)\n"
            f"{mmio_rows_md}\n"
        )

    deob_md = ""
    if deob and int(deob.get("summary", {}).get("total_unmasked_findings", 0)) > 0:
        ds = deob["summary"]
        deob_md = (
            "\n### Automated Deobfuscation & Crypto Artifacts\n"
            f"- **Single-Byte XOR**: `{ds.get('single_byte_xor_hits', 0)}` · **Rolling XOR**: `{ds.get('rolling_xor_hits', 0)}` "
            f"· **Stack Strings**: `{ds.get('stack_string_hits', 0)}` · **Encoded/Compressed**: `{ds.get('encoded_payload_hits', 0)}` "
            f"· **Extended Crypto/CRC**: `{ds.get('crypto_artifact_hits', 0)}`\n"
        )

    facts_md = ""
    if verified_facts:
        facts_md = "\n## 4. Verified Claims (from Workspace Ledger)\n\n" + "\n".join(
            f"- `[VERIFIED]` `{c['claim_type']}({c['expected']})` — {c['reason']}"
            for c in verified_facts[-20:]
        ) + "\n"

    md_text = f"""# Reverse Engineering Investigation Report — `{triage['file_name']}`

- **Generated**: `{ts}` · **Engine**: `agent-re-flow v{__version__}`
- **Target**: `{triage['target']}`
- **SHA-256**: `{triage['hashes']['sha256']}`
- **Size**: `{triage['size_bytes']:,}` bytes
- **Detected Kind**: `{triage['kind']}` · **Overall Entropy**: `{triage['overall_entropy']}` bits/byte
- **Blue-Team Exposure Grade**: **`{exposure['hardening_grade']}`** (Exposure Score `{exposure['exposure_score']}/100`)

## 1. Static Triage Summary

```json
{json.dumps(triage['details'], indent=2, ensure_ascii=False)[:3000]}
```

### Toolchains & Packers
{tc_md}

### Detected Capabilities
{cap_md}

## 2. Embedded / Firmware & Crypto Signals

- **Inferred Architecture**: `{fw['inferred_architecture']}`
- **Embedded Signatures Found**: `{fw['signature_count']}`
- **Unique Strings Extracted**: `{strings['total_unique_strings']}`

### Crypto Constants
{crypto_md}
{mmio_md}{deob_md}{proto_md}
## 3. Blue-Team Anti-RE Exposure Findings

{findings_md}
{facts_md}
## Explicit Unknowns & Boundaries

- Static deterministic analysis does not execute target code; dynamically unpacked code or runtime-computed endpoints require `agent-re rea run` with Frida/Ghidra/IDA/x64dbg.
- Recommended next commands:
""" + "\n".join(f"  - `{cmd}`" for cmd in triage["recommended_next"]) + "\n"

    md_path.write_text(md_text, encoding="utf-8")

    # ------------------------------------------------------------------
    # Zero-CDN Interactive Single-File HTML+SVG Dossier
    # ------------------------------------------------------------------
    mem_svg = _render_section_memory_map_svg(triage, fw)
    ent_svg = _render_entropy_svg(fw["entropy_profile"])
    gauge_svg = _render_exposure_gauge_svg(int(exposure["exposure_score"]), str(exposure["hardening_grade"]))

    # Toolchain/packer badges
    if toolchains:
        tc_badges = "".join(
            f"<span class='pill pill-tc cat-{_defang_html(t['category'])}' "
            f"title='{_defang_html(', '.join(t.get('evidence', [])[:4]))}'>"
            f"<strong>{_defang_html(t['name'])}</strong>"
            f"<span class='pill-sub'>{_defang_html(t['category'])} · {_defang_html(t['confidence'])}</span>"
            "</span>"
            for t in toolchains
        )
    else:
        tc_badges = "<span class='muted'>No specific toolchain or packer markers detected.</span>"

    # capa-style behavioral capability matrix
    cap_domains = ["crypto", "comm", "gui", "fs", "process", "persistence", "anti-analysis", "runtime"]
    by_cat: dict[str, list[dict[str, Any]]] = {d: [] for d in cap_domains}
    for cap in capabilities:
        cat = str(cap.get("category", "runtime"))
        by_cat.setdefault(cat, []).append(cap)

    cap_matrix_cards: list[str] = []
    for cat, items in by_cat.items():
        if not items:
            continue
        row_parts: list[str] = []
        for c in items:
            chips = "".join(f"<span class='chip'>{_defang_html(ev)}</span>" for ev in c.get("evidence", [])[:4])
            row_parts.append(
                f"<li class='searchable-item' data-group='capability' data-cat='{_defang_html(cat)}'>"
                f"<code>{_defang_html(c['id'])}</code> — {_defang_html(c['summary'])}"
                f"<div class='ev-row'>{chips}</div>"
                "</li>"
            )
        rows = "".join(row_parts)
        cap_matrix_cards.append(
            f"<div class='cap-cell' data-cap-cat='{_defang_html(cat)}'>"
            f"<div class='cap-hdr'><span>{_defang_html(cat.upper())}</span><span class='count-pill'>{len(items)}</span></div>"
            f"<ul class='cap-list'>{rows}</ul></div>"
        )
    cap_matrix_html = (
        f"<div class='cap-grid'>{''.join(cap_matrix_cards)}</div>"
        if cap_matrix_cards
        else "<p class='muted'>No behavioral capability rules triggered in static pass.</p>"
    )

    # Protocol section (rendered whenever protocol evidence exists)
    proto_section_html = ""
    if proto:
        proto_svg = _render_protocol_svg(proto)
        best = proto.get("best_checksum") or {}
        crc_cands = proto.get("all_checksum_candidates") or []
        cand_rows = "".join(
            f"<tr><td><code>{_defang_html(c['algorithm'])}</code></td>"
            f"<td>{_defang_html(c.get('placement', 'trailing'))}</td>"
            f"<td>{int(c.get('coverage_start_byte', 0))}</td>"
            f"<td>{float(c.get('match_rate', 0)) * 100:.1f}% ({c.get('matched_frames')}/{c.get('total_frames')})</td></tr>"
            for c in crc_cands[:6]
        ) or "<tr><td colspan='4'>No checksum algorithm matched >=80% of frames.</td></tr>"
        proto_section_html = (
            "<div class='card' id='protocol-panel'>"
            "<h2>Protocol CRC &amp; Field-Layout Visualization</h2>"
            f"{proto_svg}"
            "<div class='meta' style='margin-top:12px;'>"
            f"<div class='kpi'><div class='lbl'>Frames</div><div class='val'>{int(proto.get('frame_count', 0))}</div></div>"
            f"<div class='kpi'><div class='lbl'>Common Prefix</div><div class='val'>{_defang_html(proto.get('common_prefix_hex') or 'none')}</div></div>"
            f"<div class='kpi'><div class='lbl'>Best Checksum</div><div class='val'>{_defang_html(best.get('algorithm', 'none'))}</div></div>"
            f"<div class='kpi'><div class='lbl'>Match Rate</div><div class='val'>{float(best.get('match_rate', 0)) * 100:.1f}%</div></div>"
            "</div>"
            "<table style='margin-top:12px;'><thead><tr><th>Algorithm</th><th>Placement</th><th>Coverage Start</th><th>Match Rate</th></tr></thead>"
            f"<tbody>{cand_rows}</tbody></table>"
            "</div>"
        )

    # MCU MMIO Peripheral Cross-Reference section
    mmio_section_html = ""
    if mmio and mmio.get("peripherals"):
        mmio_svg = _render_mmio_map_svg(mmio)
        periph_row_parts: list[str] = []
        for per in mmio["peripherals"][:20]:
            reg_chips = ", ".join(
                f"<code>{_defang_html(r['name'])}</code>" for r in (per.get("registers") or [])[:6]
            )
            reg_html = reg_chips or "<span class='muted'>base ref</span>"
            xref_src = per.get("code_xrefs") or per.get("literal_addresses") or []
            xref_html = ", ".join(f"<code>{_defang_html(x)}</code>" for x in xref_src[:3])
            periph_row_parts.append(
                "<tr class='searchable-item' data-group='mmio'>"
                f"<td><strong><code>{_defang_html(per['name'])}</code></strong></td>"
                f"<td><code>{_defang_html(per['base_address'])}</code></td>"
                f"<td>{_defang_html(per['bus'])} / {_defang_html(per['category'])}</td>"
                f"<td>{int(per['reference_count'])}</td>"
                f"<td>{reg_html}</td>"
                f"<td>{xref_html}</td>"
                "</tr>"
            )
        periph_rows = "".join(periph_row_parts)
        cluster_pills = "".join(
            f"<span class='pill cat-mcu_sdk'><strong>{_defang_html(cl['inferred_role'])}</strong>"
            f"<span class='pill-sub'>{_defang_html(cl['region_start'])} · {_defang_html(', '.join(cl['peripherals'][:4]))}</span></span>"
            for cl in (mmio.get("driver_clusters") or [])[:8]
        )
        mmio_section_html = (
            "<div class='card' id='mmio-panel'>"
            "<h2>Firmware MMIO Peripheral Cross-Reference</h2>"
            f"{mmio_svg}"
            + (f"<div class='pill-bar' style='margin-top:12px;'>{cluster_pills}</div>" if cluster_pills else "")
            + "<table style='margin-top:10px;'><thead><tr><th>Peripheral</th><th>Base</th><th>Bus / Cat</th><th>Refs</th><th>Registers</th><th>Xrefs / Literals</th></tr></thead>"
            f"<tbody>{periph_rows}</tbody></table>"
            "</div>"
        )

    # Deobfuscation & Extended Crypto-Artifact section
    deob_section_html = ""
    if deob and int(deob.get("summary", {}).get("total_unmasked_findings", 0)) > 0:
        ds = deob["summary"]
        deob_rows_list: list[str] = []
        for item in (deob.get("xor_single_byte") or [])[:12]:
            deob_rows_list.append(
                f"<tr class='searchable-item' data-group='deobfuscate'>"
                f"<td><span class='badge sev-medium'>XOR-1B</span></td>"
                f"<td><code>{_defang_html(item['offset'])}</code></td>"
                f"<td>key=<code>{_defang_html(item['key_hex'])}</code> (crib <code>{_defang_html(item['crib'])}</code>)</td>"
                f"<td><code>{_defang_html(item['decoded'][:120])}</code></td></tr>"
            )
        for item in (deob.get("xor_rolling") or [])[:10]:
            kdisp = item.get("key_ascii") or item.get("key_hex", "")
            deob_rows_list.append(
                f"<tr class='searchable-item' data-group='deobfuscate'>"
                f"<td><span class='badge sev-high'>XOR-ROLL</span></td>"
                f"<td><code>{_defang_html(item['offset'])}</code></td>"
                f"<td>len={int(item['key_length'])} key=<code>{_defang_html(kdisp)}</code></td>"
                f"<td><code>{_defang_html(item['decoded'][:120])}</code></td></tr>"
            )
        for item in (deob.get("stack_strings") or [])[:12]:
            deob_rows_list.append(
                f"<tr class='searchable-item' data-group='deobfuscate'>"
                f"<td><span class='badge kg-note'>STACK</span></td>"
                f"<td><code>{_defang_html(item['offset'])}</code></td>"
                f"<td>{_defang_html(item['arch'])} ({_defang_html(item['method'])})</td>"
                f"<td><code>{_defang_html(item['value'][:120])}</code></td></tr>"
            )
        for item in (deob.get("encoded_payloads") or [])[:12]:
            deob_rows_list.append(
                f"<tr class='searchable-item' data-group='deobfuscate'>"
                f"<td><span class='badge sev-low'>{_defang_html(str(item['encoding']).upper())}</span></td>"
                f"<td><code>{_defang_html(item['offset'])}</code></td>"
                f"<td>{int(item['decoded_length'])} B decoded</td>"
                f"<td><code>{_defang_html(str(item['preview'])[:120])}</code></td></tr>"
            )
        for item in (deob.get("crypto_artifacts") or [])[:16]:
            deob_rows_list.append(
                f"<tr class='searchable-item' data-group='deobfuscate'>"
                f"<td><span class='badge kg-verified'>CRYPTO</span></td>"
                f"<td><code>{_defang_html(', '.join(item['offsets'][:3]))}</code></td>"
                f"<td><code>{_defang_html(item['algorithm'])}</code> ({_defang_html(item['category'])})</td>"
                f"<td>{_defang_html(item['description'])}</td></tr>"
            )
        deob_section_html = (
            "<div class='card' id='deobfuscation-panel'>"
            "<h2>Deobfuscation &amp; Crypto-Artifact Unmasker</h2>"
            "<div class='meta' style='margin-bottom:12px;'>"
            f"<div class='kpi'><div class='lbl'>Single/Rolling XOR</div><div class='val'>{int(ds['single_byte_xor_hits']) + int(ds['rolling_xor_hits'])}</div></div>"
            f"<div class='kpi'><div class='lbl'>Stack Strings</div><div class='val'>{int(ds['stack_string_hits'])}</div></div>"
            f"<div class='kpi'><div class='lbl'>Encoded / Zlib / Gzip</div><div class='val'>{int(ds['encoded_payload_hits'])}</div></div>"
            f"<div class='kpi'><div class='lbl'>Crypto / CRC Tables</div><div class='val'>{int(ds['crypto_artifact_hits'])}</div></div>"
            "</div>"
            "<table><thead><tr><th>Kind</th><th>Offset</th><th>Detail / Key</th><th>Unmasked Preview / Description</th></tr></thead>"
            f"<tbody>{''.join(deob_rows_list)}</tbody></table>"
            "</div>"
        )

    # SARIF 2.1.0 findings table
    finding_rows = "".join(
        f"<tr class='searchable-item' data-group='sarif'>"
        f"<td><span class='badge sev-{_defang_html(f['severity'])}'>{_defang_html(f['severity'].upper())}</span></td>"
        f"<td><code>{_defang_html(_SARIF_LEVEL_MAP.get(str(f['severity']).lower(), 'warning'))}</code></td>"
        f"<td><code>{_defang_html(f['code'])}</code></td>"
        f"<td>+{int(f.get('points', 0))}</td>"
        f"<td>{_defang_html(f['title'])}</td>"
        f"<td>{_defang_html(f['remediation'])}</td></tr>"
        for f in exposure["findings"]
    ) or "<tr><td colspan='6'>No high-risk exposure findings triggered.</td></tr>"

    gap_chips = "".join(
        f"<span class='chip'>{_defang_html(g)}</span>"
        for g in exposure.get("known_coverage_gaps", [])
    )

    # Knowledge graph collapsible panels (Verified Facts, Hypotheses, Annotations, Open Unknowns)
    facts_li = "".join(
        f"<li class='searchable-item kg-item' data-kg='facts'>"
        f"<span class='badge kg-verified'>VERIFIED</span> "
        f"<code>{_defang_html(c.get('claim_type', 'fact'))}({_defang_html(c.get('expected', ''))})</code> — "
        f"{_defang_html(c.get('reason', ''))}</li>"
        for c in verified_facts[-30:]
    ) or "<li class='muted'>No verified ledger claims recorded yet.</li>"

    hyp_li = "".join(
        f"<li class='searchable-item kg-item' data-kg='hypotheses'>"
        f"<span class='badge kg-refuted'>{_defang_html(h.get('status', 'HYPOTHESIS'))}</span> "
        f"<code>{_defang_html(h.get('claim_type', 'hypothesis'))}({_defang_html(h.get('expected', h.get('statement', '')))})</code> — "
        f"{_defang_html(h.get('reason', ''))}</li>"
        for h in hypotheses[-30:]
    ) or "<li class='muted'>No refuted or open hypotheses recorded.</li>"

    ann_li = "".join(
        f"<li class='searchable-item kg-item' data-kg='annotations'>"
        f"<span class='badge kg-note'>{_defang_html(a.get('kind', 'symbol'))}</span> "
        f"<code>{_defang_html(a.get('address_or_symbol', ''))}</code> &rarr; "
        f"<strong>{_defang_html(a.get('name', ''))}</strong>"
        f"{(' — ' + _defang_html(a.get('note', ''))) if a.get('note') else ''}</li>"
        for a in annotations[-50:]
    ) or "<li class='muted'>No symbol/offset annotations recorded yet.</li>"

    default_unknowns = [
        {
            "topic": "static_boundary",
            "detail": "Static deterministic analysis does not execute target code; dynamic runtime behavior remains unverified.",
            "next_action": "agent-re decompile --action status",
        }
    ]
    all_unknowns = open_unknowns[-25:] + default_unknowns
    unk_li = "".join(
        f"<li class='searchable-item kg-item' data-kg='unknowns'>"
        f"<span class='badge kg-unk'>UNKNOWN</span> "
        f"<strong>{_defang_html(u.get('topic', 'unknown'))}</strong>: {_defang_html(u.get('detail', ''))}"
        f"{(' · Next: <code>' + _defang_html(u.get('next_action', '')) + '</code>') if u.get('next_action') else ''}</li>"
        for u in all_unknowns
    )

    inline_js = """
(function () {
  var searchEl = document.getElementById('dossier-search');
  var statusEl = document.getElementById('search-status');
  var activeFilter = 'all';

  function applyFilter() {
    var q = (searchEl && searchEl.value ? searchEl.value : '').trim().toLowerCase();
    var items = document.querySelectorAll('.searchable-item');
    var shown = 0;
    for (var i = 0; i < items.length; i++) {
      var el = items[i];
      var kg = el.getAttribute('data-kg') || '';
      var grp = el.getAttribute('data-group') || '';
      var txt = (el.textContent || '').toLowerCase();
      var filterOk = activeFilter === 'all' || kg === activeFilter || grp === activeFilter;
      var queryOk = !q || txt.indexOf(q) !== -1;
      var visible = filterOk && queryOk;
      el.style.display = visible ? '' : 'none';
      if (visible) shown++;
    }
    if (statusEl) {
      statusEl.textContent = q || activeFilter !== 'all'
        ? ('Showing ' + shown + ' matching item(s)')
        : ('Total indexed items: ' + items.length);
    }
  }

  if (searchEl) {
    searchEl.addEventListener('input', applyFilter);
  }
  var btns = document.querySelectorAll('[data-filter-btn]');
  for (var j = 0; j < btns.length; j++) {
    btns[j].addEventListener('click', function (ev) {
      activeFilter = ev.currentTarget.getAttribute('data-filter-btn') || 'all';
      for (var k = 0; k < btns.length; k++) {
        btns[k].classList.toggle('active', btns[k] === ev.currentTarget);
      }
      applyFilter();
    });
  }
  applyFilter();
})();
"""

    html_text = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>RE Engineering Dossier — {_defang_html(triage['file_name'])}</title>
<style>
  :root {{ --bg:#f1f5f9; --card:#ffffff; --border:#e2e8f0; --text:#0f172a; --muted:#475569; --accent:#2563eb; }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif; margin: 0; background: var(--bg); color: var(--text); line-height: 1.5; }}
  .wrap {{ max-width: 1040px; margin: 22px auto; padding: 0 18px 44px; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px 22px; margin-bottom: 16px; box-shadow: 0 1px 2px rgba(15,23,42,0.04); }}
  h1 {{ margin: 0 0 6px; font-size: 21px; letter-spacing: -0.01em; }}
  h2 {{ margin: 0 0 12px; font-size: 15px; border-bottom: 1px solid var(--border); padding-bottom: 7px; color: #1e293b; }}
  .sub {{ font-size: 12px; color: var(--muted); }}
  .muted {{ font-size: 13px; color: #64748b; }}
  .meta {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin-top: 12px; }}
  .kpi {{ background: #f8fafc; border: 1px solid var(--border); border-radius: 8px; padding: 9px 12px; }}
  .kpi .lbl {{ font-size: 10.5px; color: #64748b; text-transform: uppercase; letter-spacing: 0.05em; }}
  .kpi .val {{ font-size: 16px; font-weight: 700; margin-top: 2px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; word-break: break-all; }}
  code {{ background: #f1f5f9; padding: 1px 5px; border-radius: 4px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; }}
  .pill-bar {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }}
  .pill {{ display: inline-flex; align-items: center; gap: 6px; padding: 5px 10px; border-radius: 999px; border: 1px solid #cbd5e1; background: #f8fafc; font-size: 12px; }}
  .pill-sub {{ font-size: 10.5px; color: #475569; font-family: ui-monospace, monospace; }}
  .cat-packer {{ border-color: #f87171; background: #fef2f2; }}
  .cat-compiler {{ border-color: #60a5fa; background: #eff6ff; }}
  .cat-runtime, .cat-framework {{ border-color: #a78bfa; background: #f5f3ff; }}
  .cat-mcu_sdk {{ border-color: #34d399; background: #ecfdf5; }}
  .cap-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }}
  .cap-cell {{ border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; background: #f8fafc; }}
  .cap-hdr {{ display: flex; justify-content: space-between; align-items: center; font-size: 11px; font-weight: 700; color: #334155; margin-bottom: 8px; }}
  .count-pill {{ background: #e2e8f0; color: #0f172a; padding: 1px 7px; border-radius: 999px; font-family: ui-monospace, monospace; }}
  .cap-list {{ list-style: none; padding: 0; margin: 0; font-size: 12.5px; }}
  .cap-list li {{ padding: 6px 0; border-top: 1px dashed #cbd5e1; }}
  .cap-list li:first-child {{ border-top: none; padding-top: 0; }}
  .ev-row {{ display: flex; flex-wrap: wrap; gap: 4px; margin-top: 4px; }}
  .chip {{ display: inline-block; background: #e2e8f0; color: #334155; padding: 1px 6px; border-radius: 4px; font-size: 11px; font-family: ui-monospace, monospace; }}
  .exp-grid {{ display: flex; flex-wrap: wrap; gap: 18px; align-items: center; margin-bottom: 14px; }}
  .exp-meta {{ flex: 1 1 320px; font-size: 13px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  th, td {{ text-align: left; padding: 7px 9px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ background: #f8fafc; color: #475569; font-weight: 600; }}
  .badge {{ display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 10.5px; font-weight: 700; color: #fff; font-family: ui-monospace, monospace; }}
  .sev-critical {{ background: #991b1b; }} .sev-high {{ background: #dc2626; }} .sev-medium {{ background: #d97706; }} .sev-low {{ background: #2563eb; }}
  .kg-verified {{ background: #15803d; }} .kg-refuted {{ background: #b91c1c; }} .kg-note {{ background: #4f46e5; }} .kg-unk {{ background: #475569; }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 12px; }}
  .search-input {{ flex: 1 1 240px; padding: 7px 11px; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 13px; }}
  .filter-btn {{ padding: 6px 10px; border: 1px solid #cbd5e1; background: #f8fafc; border-radius: 8px; font-size: 12px; cursor: pointer; color: #334155; }}
  .filter-btn.active {{ background: var(--accent); color: #fff; border-color: var(--accent); }}
  details.kg-box {{ border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; margin-bottom: 10px; background: #f8fafc; }}
  details.kg-box summary {{ cursor: pointer; font-weight: 600; font-size: 13px; color: #1e293b; }}
  details.kg-box ul {{ margin: 8px 0 2px; padding-left: 18px; font-size: 12.5px; }}
  details.kg-box li {{ margin-bottom: 5px; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 12px; margin: 8px 0 0; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>Reverse Engineering Dossier · {_defang_html(triage['file_name'])}</h1>
    <div class="sub">Generated {_defang_html(ts)} · <code>agent-re-flow v{_defang_html(__version__)}</code> · SHA-256 <code>{_defang_html(triage['hashes']['sha256'])}</code></div>
    <div class="meta">
      <div class="kpi"><div class="lbl">Artifact Kind</div><div class="val">{_defang_html(triage['kind'])}</div></div>
      <div class="kpi"><div class="lbl">Size</div><div class="val">{triage['size_bytes']:,} B</div></div>
      <div class="kpi"><div class="lbl">Overall Entropy</div><div class="val">{triage['overall_entropy']}</div></div>
      <div class="kpi"><div class="lbl">Inferred Arch</div><div class="val">{_defang_html(fw['inferred_architecture'])}</div></div>
      <div class="kpi"><div class="lbl">Hardening Grade</div><div class="val">{_defang_html(exposure['hardening_grade'])} ({exposure['exposure_score']}/100)</div></div>
    </div>
  </div>

  <div class="card">
    <h2>Section / Memory Map &amp; Sliding-Window Entropy Sparkline</h2>
    <div style="margin-bottom:12px;">{mem_svg}</div>
    <div>{ent_svg}</div>
  </div>

  <div class="card">
    <h2>Toolchains &amp; Packers · capa-Style Behavioral Capability Matrix</h2>
    <div class="pill-bar">{tc_badges}</div>
    {cap_matrix_html}
  </div>

  {mmio_section_html}

  {deob_section_html}

  {proto_section_html}

  <div class="card">
    <h2>Blue-Team Anti-RE Exposure Score Gauge &amp; SARIF 2.1.0 Findings</h2>
    <div class="exp-grid">
      <div>{gauge_svg}</div>
      <div class="exp-meta">
        <div><strong>Score Scope:</strong> {_defang_html(exposure.get('score_scope', ''))}</div>
        <div style="margin-top:8px;"><strong>Known Coverage Gaps:</strong><div class="ev-row" style="margin-top:4px;">{gap_chips}</div></div>
      </div>
    </div>
    <table>
      <thead><tr><th>Severity</th><th>SARIF Level</th><th>Rule ID</th><th>Pts</th><th>Finding</th><th>Remediation</th></tr></thead>
      <tbody>{finding_rows}</tbody>
    </table>
  </div>

  <div class="card" id="knowledge-graph">
    <h2>.agent-re/ Knowledge Graph &amp; Interactive Filter</h2>
    <div class="toolbar">
      <input type="search" id="dossier-search" class="search-input" placeholder="Search verified facts, hypotheses, annotations, unknowns, capabilities, SARIF findings..." aria-label="Filter dossier items" />
      <button type="button" class="filter-btn active" data-filter-btn="all">All</button>
      <button type="button" class="filter-btn" data-filter-btn="facts">Facts ({len(verified_facts)})</button>
      <button type="button" class="filter-btn" data-filter-btn="hypotheses">Hypotheses ({len(hypotheses)})</button>
      <button type="button" class="filter-btn" data-filter-btn="annotations">Annotations ({len(annotations)})</button>
      <button type="button" class="filter-btn" data-filter-btn="unknowns">Unknowns ({len(all_unknowns)})</button>
      <button type="button" class="filter-btn" data-filter-btn="mmio">MMIO ({len(mmio['peripherals']) if mmio and mmio.get('peripherals') else 0})</button>
      <button type="button" class="filter-btn" data-filter-btn="deobfuscate">Deobfuscate ({int(deob['summary']['total_unmasked_findings']) if deob and deob.get('summary') else 0})</button>
      <span id="search-status" class="sub"></span>
    </div>
    <details class="kg-box" open>
      <summary>Verified Ledger Facts ({len(verified_facts)})</summary>
      <ul>{facts_li}</ul>
    </details>
    <details class="kg-box" open>
      <summary>Hypotheses &amp; Refuted Claims ({len(hypotheses)})</summary>
      <ul>{hyp_li}</ul>
    </details>
    <details class="kg-box" open>
      <summary>Symbol &amp; Offset Annotations ({len(annotations)})</summary>
      <ul>{ann_li}</ul>
    </details>
    <details class="kg-box" open>
      <summary>Explicit Unknowns &amp; Boundaries ({len(all_unknowns)})</summary>
      <ul>{unk_li}</ul>
    </details>
  </div>

  <div class="card">
    <h2>Recommended Next Steps</h2>
    <pre>{_defang_html(chr(10).join(triage['recommended_next']))}</pre>
  </div>
</div>
<script>{inline_js}</script>
</body>
</html>
"""
    html_path.write_text(html_text, encoding="utf-8")

    result: dict[str, Any] = {
        "target": triage["target"],
        "markdown_report": str(md_path),
        "html_report": str(html_path),
        "evidence_json": str(json_path),
        "exposure_grade": exposure["hardening_grade"],
        "exposure_score": exposure["exposure_score"],
        "has_protocol_visualization": proto is not None,
        "has_mmio_visualization": bool(mmio and mmio.get("peripherals")),
        "has_deobfuscation_findings": bool(deob and int(deob.get("summary", {}).get("total_unmasked_findings", 0)) > 0),
    }

    if ai_pack:
        pack_dir = out / f"{stem}_ai_pack"
        result["ai_pack_dir"] = _write_ai_workspace_pack(
            pack_dir,
            target,
            triage,
            strings,
            exposure,
            fw,
            verified_facts,
            open_unknowns,
            mmio=mmio,
            deob=deob,
        )

    return result
