"""Zero-CDN offline HTML (+ inline SVG charts), Markdown, and IDA-NO-MCP-style AI workspace report generator."""

from __future__ import annotations

import html
import json
import time
from pathlib import Path
from typing import Any

from agent_re_flow.binary_parser import triage_artifact
from agent_re_flow.disasm_bridge import disassemble_binary
from agent_re_flow.exposure_audit import audit_exposure
from agent_re_flow.firmware import analyze_firmware
from agent_re_flow.ledger import EvidenceLedger
from agent_re_flow.strings_crypto import extract_strings_and_iocs


def _render_entropy_svg(entropy_profile: list[dict[str, Any]]) -> str:
    """Render an inline zero-CDN SVG bar chart of block Shannon entropy (0..8 bits/byte)."""
    if not entropy_profile:
        return '<svg width="640" height="80" xmlns="http://www.w3.org/2000/svg"><text x="16" y="44" fill="#64748b" font-size="13">No entropy profile blocks available.</text></svg>'

    w, h = 760, 180
    pad_l, pad_r, pad_t, pad_b = 46, 16, 18, 28
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b
    n = len(entropy_profile)
    bar_w = max(2.0, plot_w / max(1, n))

    bars: list[str] = []
    for i, blk in enumerate(entropy_profile):
        ent = float(blk["entropy"])
        bh = (ent / 8.0) * plot_h
        x = pad_l + i * (plot_w / max(1, n))
        y = pad_t + plot_h - bh
        color = "#dc2626" if ent >= 7.3 else ("#2563eb" if ent >= 4.2 else "#94a3b8")
        bars.append(
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{max(1.5, bar_w - 0.8):.1f}" height="{bh:.1f}" fill="{color}" rx="1">'
            f'<title>{html.escape(blk["offset_hex"])}: entropy={ent:.2f} ({html.escape(blk["classification"])})</title></rect>'
        )

    y_73 = pad_t + plot_h * (1.0 - 7.3 / 8.0)
    return (
        f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Shannon Entropy Profile">'
        f'<rect width="{w}" height="{h}" fill="#f8fafc" rx="8" stroke="#e2e8f0"/>'
        f'<line x1="{pad_l}" y1="{y_73:.1f}" x2="{w - pad_r}" y2="{y_73:.1f}" stroke="#ef4444" stroke-dasharray="4 4" stroke-width="1"/>'
        f'<text x="{pad_l + 4}" y="{y_73 - 4:.1f}" fill="#b91c1c" font-size="10" font-family="ui-monospace,monospace">7.3 compressed/encrypted threshold</text>'
        f'<text x="8" y="{pad_t + 10}" fill="#475569" font-size="10" font-family="ui-monospace,monospace">8.0</text>'
        f'<text x="8" y="{pad_t + plot_h}" fill="#475569" font-size="10" font-family="ui-monospace,monospace">0.0</text>'
        + "".join(bars)
        + f'<text x="{pad_l}" y="{h - 8}" fill="#475569" font-size="10" font-family="ui-monospace,monospace">0x0</text>'
        + f'<text x="{w - pad_r - 70}" y="{h - 8}" fill="#475569" font-size="10" font-family="ui-monospace,monospace">{html.escape(entropy_profile[-1]["offset_hex"])}</text>'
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
) -> dict[str, Any]:
    """Generate Markdown, zero-CDN HTML+SVG, JSON evidence bundle, and optional AI workspace pack."""
    triage = triage_artifact(target)
    strings = extract_strings_and_iocs(
        target,
        min_length=5,
        max_strings=2000 if ai_pack else 100,
        include_crypto=True,
    )
    exposure = audit_exposure(target)
    fw = analyze_firmware(target)

    verified_facts: list[dict[str, Any]] = []
    open_unknowns: list[dict[str, Any]] = []
    if workspace is not None:
        ledger = EvidenceLedger(workspace)
        if ledger.summary_path.is_file():
            summary = ledger.load_summary()
            verified_facts = [c for c in summary.get("claims", []) if c.get("status") == "VERIFIED"]
            open_unknowns = list(summary.get("knowledge", {}).get("unknowns", []))

    out = Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    stem = Path(triage["file_name"]).stem
    md_path = out / f"{stem}_re_report.md"
    html_path = out / f"{stem}_re_report.html"
    json_path = out / f"{stem}_re_evidence.json"

    toolchains = triage.get("toolchains", [])
    capabilities = triage.get("capabilities", [])

    ts = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    bundle = {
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
        },
        "exposure": exposure,
        "verified_facts": verified_facts[-30:],
        "unknowns_and_limits": [
            "Static deterministic analysis only; runtime-decrypted payloads or dynamic reflection require Frida/GDB/x64dbg/REA dynamic sessions.",
            "Heuristic MMIO and crypto constant hits confirm byte signatures, not necessarily reachable runtime call paths.",
            *[f"{u.get('topic', 'unknown')}: {u.get('detail', '')}" for u in open_unknowns[-10:]],
        ],
    }
    json_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")

    # Markdown report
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

    facts_md = ""
    if verified_facts:
        facts_md = "\n## 4. Verified Claims (from Workspace Ledger)\n\n" + "\n".join(
            f"- `[VERIFIED]` `{c['claim_type']}({c['expected']})` — {c['reason']}"
            for c in verified_facts[-20:]
        ) + "\n"

    md_text = f"""# Reverse Engineering Investigation Report — `{triage['file_name']}`

- **Generated**: `{ts}`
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

## 3. Blue-Team Anti-RE Exposure Findings

{findings_md}
{facts_md}
## Explicit Unknowns & Boundaries

- Static deterministic analysis does not execute target code; dynamically unpacked code or runtime-computed endpoints require `agent-re rea run` with Frida/Ghidra/IDA/x64dbg.
- Recommended next commands:
""" + "\n".join(f"  - `{cmd}`" for cmd in triage["recommended_next"]) + "\n"

    md_path.write_text(md_text, encoding="utf-8")

    # Zero-CDN offline HTML + inline SVG report (NEVER include raw http/https URLs in HTML!)
    ent_svg = _render_entropy_svg(fw["entropy_profile"])
    finding_rows = "".join(
        f"<tr><td><span class='badge sev-{html.escape(f['severity'])}'>{html.escape(f['severity'].upper())}</span></td>"
        f"<td><code>{html.escape(f['code'])}</code></td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in exposure["findings"]
    ) or "<tr><td colspan='4'>No high-risk exposure findings triggered.</td></tr>"

    tc_rows = "".join(
        f"<tr><td><strong>{html.escape(t['name'])}</strong></td><td><code>{html.escape(t['category'])}</code></td>"
        f"<td>{html.escape(t['confidence'])}</td><td><code>{html.escape(', '.join(t['evidence'][:4]))}</code></td></tr>"
        for t in toolchains
    ) or "<tr><td colspan='4'>No specific toolchain or packer markers detected.</td></tr>"

    cap_rows = "".join(
        f"<tr><td><code>{html.escape(c['id'])}</code></td><td>{html.escape(c['summary'])}</td>"
        f"<td><code>{html.escape(', '.join(c['evidence'][:4]))}</code></td></tr>"
        for c in capabilities
    ) or "<tr><td colspan='3'>No capability rules triggered.</td></tr>"

    facts_html = ""
    if verified_facts:
        li = "".join(
            f"<li><code>VERIFIED</code> <code>{html.escape(c['claim_type'])}({html.escape(c['expected'])})</code> — {html.escape(c['reason'])}</li>"
            for c in verified_facts[-20:]
        )
        facts_html = f"<div class='card'><h2>Verified Ledger Facts</h2><ul style='font-size:13px;padding-left:20px;margin:0;'>{li}</ul></div>"

    html_text = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>RE Report — {html.escape(triage['file_name'])}</title>
<style>
  body {{ font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; margin: 0; background: #f1f5f9; color: #0f172a; line-height: 1.5; }}
  .wrap {{ max-width: 980px; margin: 24px auto; padding: 0 20px 40px; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 20px 24px; margin-bottom: 18px; }}
  h1 {{ margin: 0 0 8px; font-size: 22px; }}
  h2 {{ margin: 0 0 12px; font-size: 16px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }}
  .meta {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; margin-top: 12px; }}
  .kpi {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px 12px; }}
  .kpi .lbl {{ font-size: 11px; color: #64748b; text-transform: uppercase; letter-spacing: 0.04em; }}
  .kpi .val {{ font-size: 17px; font-weight: 700; margin-top: 2px; font-family: ui-monospace, monospace; }}
  code {{ background: #f1f5f9; padding: 1px 5px; border-radius: 4px; font-family: ui-monospace, monospace; font-size: 12px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
  th {{ background: #f8fafc; color: #475569; font-weight: 600; }}
  .badge {{ display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 700; color: #fff; }}
  .sev-critical {{ background: #991b1b; }} .sev-high {{ background: #dc2626; }} .sev-medium {{ background: #d97706; }} .sev-low {{ background: #2563eb; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 12px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>Reverse Engineering Investigation Report · {html.escape(triage['file_name'])}</h1>
    <div style="font-size:12px;color:#475569;">Generated {html.escape(ts)} · SHA-256 <code>{html.escape(triage['hashes']['sha256'])}</code></div>
    <div class="meta">
      <div class="kpi"><div class="lbl">Artifact Kind</div><div class="val">{html.escape(triage['kind'])}</div></div>
      <div class="kpi"><div class="lbl">Size</div><div class="val">{triage['size_bytes']:,} B</div></div>
      <div class="kpi"><div class="lbl">Overall Entropy</div><div class="val">{triage['overall_entropy']}</div></div>
      <div class="kpi"><div class="lbl">Hardening Grade</div><div class="val">{html.escape(exposure['hardening_grade'])} ({exposure['exposure_score']}/100)</div></div>
    </div>
  </div>
  <div class="card">
    <h2>Toolchains &amp; Packers</h2>
    <table>
      <thead><tr><th>Name</th><th>Category</th><th>Confidence</th><th>Evidence</th></tr></thead>
      <tbody>{tc_rows}</tbody>
    </table>
  </div>
  <div class="card">
    <h2>Detected Capabilities</h2>
    <table>
      <thead><tr><th>Capability ID</th><th>Summary</th><th>Evidence</th></tr></thead>
      <tbody>{cap_rows}</tbody>
    </table>
  </div>
  <div class="card">
    <h2>Sliding-Window Shannon Entropy Map</h2>
    {ent_svg}
  </div>
  <div class="card">
    <h2>Blue-Team Anti-RE Exposure Findings</h2>
    <table>
      <thead><tr><th>Severity</th><th>Code</th><th>Finding</th><th>Remediation</th></tr></thead>
      <tbody>{finding_rows}</tbody>
    </table>
  </div>
  {facts_html}
  <div class="card">
    <h2>Explicit Unknowns &amp; Next Steps</h2>
    <p style="font-size:13px;color:#475569;">Static deterministic analysis does not execute target code. Escalate dynamic or deep decompilation tasks to the <code>morluto/rea</code> base engine:</p>
    <pre>{html.escape(chr(10).join(triage['recommended_next']))}</pre>
  </div>
</div>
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
        )

    return result
